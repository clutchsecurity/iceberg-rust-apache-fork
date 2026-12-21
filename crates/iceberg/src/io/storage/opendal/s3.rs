// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use backon::{ExponentialBuilder, Retryable};
use opendal::services::S3Config;
use opendal::{Configurator, Operator};
/// AWS credentials: access key ID, secret access key, and optional session token.
pub use reqsign_aws_v4::Credential as AwsCredential;
use reqsign_aws_v4::DefaultCredentialProvider;
/// Trait for types that can asynchronously supply [`AwsCredential`] to a [`CustomAwsCredentialLoader`].
pub use reqsign_core::ProvideCredential;
use reqsign_core::{Context, Env, OsEnv, ProvideCredentialChain, ProvideCredentialDyn};
use url::Url;

use crate::io::{
    CLIENT_REGION, S3_ACCESS_KEY_ID, S3_ALLOW_ANONYMOUS, S3_ASSUME_ROLE_ARN,
    S3_ASSUME_ROLE_EXTERNAL_ID, S3_ASSUME_ROLE_SESSION_NAME, S3_DISABLE_CONFIG_LOAD,
    S3_DISABLE_EC2_METADATA, S3_ENDPOINT, S3_PATH_STYLE_ACCESS, S3_REGION, S3_SECRET_ACCESS_KEY,
    S3_SESSION_TOKEN, S3_SSE_KEY, S3_SSE_MD5, S3_SSE_TYPE, is_truthy,
};
use crate::{Error, ErrorKind, Result};

/// Parse iceberg props to s3 config.
pub(crate) fn s3_config_parse(mut m: HashMap<String, String>) -> Result<S3Config> {
    let mut cfg = S3Config::default();
    if let Some(endpoint) = m.remove(S3_ENDPOINT) {
        cfg.endpoint = Some(endpoint);
    };
    if let Some(access_key_id) = m.remove(S3_ACCESS_KEY_ID) {
        cfg.access_key_id = Some(access_key_id);
    };
    if let Some(secret_access_key) = m.remove(S3_SECRET_ACCESS_KEY) {
        cfg.secret_access_key = Some(secret_access_key);
    };
    if let Some(session_token) = m.remove(S3_SESSION_TOKEN) {
        cfg.session_token = Some(session_token);
    };
    if let Some(region) = m.remove(S3_REGION) {
        cfg.region = Some(region);
    };
    if let Some(region) = m.remove(CLIENT_REGION) {
        cfg.region = Some(region);
    };
    if let Some(path_style_access) = m.remove(S3_PATH_STYLE_ACCESS) {
        cfg.enable_virtual_host_style = !is_truthy(path_style_access.to_lowercase().as_str());
    };
    if let Some(arn) = m.remove(S3_ASSUME_ROLE_ARN) {
        cfg.role_arn = Some(arn);
    }
    if let Some(external_id) = m.remove(S3_ASSUME_ROLE_EXTERNAL_ID) {
        cfg.external_id = Some(external_id);
    };
    if let Some(session_name) = m.remove(S3_ASSUME_ROLE_SESSION_NAME) {
        cfg.role_session_name = Some(session_name);
    };
    let s3_sse_key = m.remove(S3_SSE_KEY);
    if let Some(sse_type) = m.remove(S3_SSE_TYPE) {
        match sse_type.to_lowercase().as_str() {
            // No Server Side Encryption
            "none" => {}
            // S3 SSE-S3 encryption (S3 managed keys). https://docs.aws.amazon.com/AmazonS3/latest/dev/UsingServerSideEncryption.html
            "s3" => {
                cfg.server_side_encryption = Some("AES256".to_string());
            }
            // S3 SSE KMS, either using default or custom KMS key. https://docs.aws.amazon.com/AmazonS3/latest/dev/UsingKMSEncryption.html
            "kms" => {
                cfg.server_side_encryption = Some("aws:kms".to_string());
                cfg.server_side_encryption_aws_kms_key_id = s3_sse_key;
            }
            // S3 SSE-C, using customer managed keys. https://docs.aws.amazon.com/AmazonS3/latest/dev/ServerSideEncryptionCustomerKeys.html
            "custom" => {
                cfg.server_side_encryption_customer_algorithm = Some("AES256".to_string());
                cfg.server_side_encryption_customer_key = s3_sse_key;
                cfg.server_side_encryption_customer_key_md5 = m.remove(S3_SSE_MD5);
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::DataInvalid,
                    format!(
                        "Invalid {S3_SSE_TYPE}: {sse_type}. Expected one of (custom, kms, s3, none)"
                    ),
                ));
            }
        }
    };

    if let Some(allow_anonymous) = m.remove(S3_ALLOW_ANONYMOUS)
        && is_truthy(allow_anonymous.to_lowercase().as_str())
    {
        cfg.skip_signature = true;
    }
    if let Some(disable_ec2_metadata) = m.remove(S3_DISABLE_EC2_METADATA)
        && is_truthy(disable_ec2_metadata.to_lowercase().as_str())
    {
        cfg.disable_ec2_metadata = true;
    };
    if let Some(disable_config_load) = m.remove(S3_DISABLE_CONFIG_LOAD)
        && is_truthy(disable_config_load.to_lowercase().as_str())
    {
        cfg.disable_config_load = true;
    };

    Ok(cfg)
}

/// Build new opendal operator from give path.
pub(crate) fn s3_config_build(
    cfg: &S3Config,
    customized_credential_load: &Option<CustomAwsCredentialLoader>,
    path: &str,
) -> Result<Operator> {
    let url = Url::parse(path)?;
    let bucket = url.host_str().ok_or_else(|| {
        Error::new(
            ErrorKind::DataInvalid,
            format!("Invalid s3 url: {path}, missing bucket"),
        )
    })?;

    let mut cfg = cfg.clone();
    let provider = retrying_credential_provider(&mut cfg, customized_credential_load, &OsEnv);

    let mut builder = cfg
        .into_builder()
        // Set bucket name.
        .bucket(bucket);

    if let Some(provider) = provider {
        let chain = ProvideCredentialChain::new().push(provider);
        builder = builder.credential_provider_chain(chain);
    }

    Ok(Operator::new(builder)?)
}

type DynAwsCredentialProvider = Arc<dyn ProvideCredentialDyn<Credential = AwsCredential>>;

/// Picks the credential provider to wrap in a retry, or `None` to keep opendal's own chain (static
/// keys, `role_arn`). Under web identity it also turns off the instance role for every chain, and
/// the container and `credential_process` providers for the default chain.
fn retrying_credential_provider(
    cfg: &mut S3Config,
    customized_credential_load: &Option<CustomAwsCredentialLoader>,
    env: &impl Env,
) -> Option<RetryingCredentialProvider> {
    let web_identity = uses_web_identity(env);
    // The instance role is a different identity, so don't use it when web identity fails.
    cfg.disable_ec2_metadata |= web_identity;

    let has_static_key = cfg.access_key_id.is_some() && cfg.secret_access_key.is_some();
    let inner: DynAwsCredentialProvider = match customized_credential_load {
        Some(loader) => Arc::clone(&loader.0),
        None if cfg.role_arn.is_none() && !has_static_key => {
            Arc::new(default_credential_provider(cfg, web_identity))
        }
        None => return None,
    };
    Some(RetryingCredentialProvider {
        inner,
        retry_no_credential: web_identity,
    })
}

fn uses_web_identity(env: &impl Env) -> bool {
    env.var("AWS_ROLE_ARN").is_some()
        && env
            .var("AWS_WEB_IDENTITY_TOKEN_FILE")
            .is_some_and(|path| !path.is_empty())
}

/// The provider opendal's S3 builder uses when nothing is overridden, and under web identity
/// without the other providers a failed web identity load would fall through to.
///
/// Copied from `S3Builder::build` in opendal-service-s3 (`backend.rs`): check it on every opendal
/// upgrade.
fn default_credential_provider(cfg: &S3Config, web_identity: bool) -> DefaultCredentialProvider {
    let mut builder = DefaultCredentialProvider::builder();
    if cfg.disable_config_load {
        builder = builder.no_env().no_profile();
    } else if let Some(profile) = cfg.profile.as_deref().filter(|profile| !profile.is_empty()) {
        builder = builder.with_profile(profile);
    }
    if cfg.disable_ec2_metadata {
        builder = builder.no_imds();
    }
    if web_identity {
        // The container (ECS, EKS Pod Identity) and `credential_process` are other identities too.
        builder = builder.no_ecs().no_process();
    }
    builder.build()
}

/// Retries a credential load that failed with a retryable error, e.g. a throttled STS call.
///
/// opendal's `RetryLayer` can't: a credential error reaches it as a permanent signing error.
#[derive(Debug)]
struct RetryingCredentialProvider {
    inner: DynAwsCredentialProvider,
    /// Also retry "no credential". Set under web identity, where reqsign's provider chains return
    /// it when the STS call fails. Elsewhere it means there are no credentials, so fail at once.
    retry_no_credential: bool,
}

impl ProvideCredential for RetryingCredentialProvider {
    type Credential = AwsCredential;

    async fn provide_credential(
        &self,
        ctx: &Context,
    ) -> reqsign_core::Result<Option<AwsCredential>> {
        // `RetryLayer` retries a timed out operation, and with it this whole loop, so stop well
        // within the `TimeoutLayer`'s default 10s per IO.
        const RETRY_BUDGET: Duration = Duration::from_secs(5);

        let backoff = ExponentialBuilder::default()
            .with_min_delay(Duration::from_millis(300))
            .with_max_times(3)
            .with_jitter();
        let load = || async {
            match self.inner.provide_credential(ctx).await? {
                None if self.retry_no_credential => Err(reqsign_core::Error::credential_invalid(
                    "no provider returned a credential",
                )
                .set_retryable(true)),
                credential => Ok(credential),
            }
        };
        let start = Instant::now();
        load.retry(backoff)
            .when(|err| err.is_retryable() && start.elapsed() < RETRY_BUDGET)
            .notify(|err, delay| tracing::warn!("Retrying AWS credential load in {delay:?}: {err}"))
            .await
    }
}

/// Custom AWS credential loader.
///
/// Wraps any [`ProvideCredential`] implementation for use with the S3 storage backend.
/// This can be used to load credentials from a custom source, such as the AWS SDK.
///
/// This should be set as an extension on `FileIOBuilder`.
pub struct CustomAwsCredentialLoader(Arc<dyn ProvideCredentialDyn<Credential = AwsCredential>>);

impl Clone for CustomAwsCredentialLoader {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl std::fmt::Debug for CustomAwsCredentialLoader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustomAwsCredentialLoader")
            .finish_non_exhaustive()
    }
}

impl CustomAwsCredentialLoader {
    /// Create a new custom AWS credential loader from any [`ProvideCredential`] implementation.
    pub fn new(provider: impl ProvideCredential<Credential = AwsCredential> + 'static) -> Self {
        Self(Arc::new(provider) as Arc<dyn ProvideCredentialDyn<Credential = AwsCredential>>)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mockito::{Matcher, Server};
    use opendal::HttpTransporter;
    use reqsign_core::StaticEnv;

    use super::*;
    use crate::io::FileIOBuilder;

    /// Answers its n-th load (counting from 0) with `script(n)`.
    #[derive(Debug)]
    struct ScriptedProvider {
        loads: AtomicUsize,
        script: fn(usize) -> reqsign_core::Result<Option<AwsCredential>>,
    }

    impl ScriptedProvider {
        fn new(script: fn(usize) -> reqsign_core::Result<Option<AwsCredential>>) -> Self {
            Self {
                loads: AtomicUsize::new(0),
                script,
            }
        }
    }

    impl ProvideCredential for ScriptedProvider {
        type Credential = AwsCredential;

        async fn provide_credential(
            &self,
            _ctx: &Context,
        ) -> reqsign_core::Result<Option<AwsCredential>> {
            (self.script)(self.loads.fetch_add(1, Ordering::SeqCst))
        }
    }

    #[tokio::test]
    async fn test_failed_credential_load_is_retried() {
        let mut server = Server::new_async().await;
        let head = server
            .mock("HEAD", Matcher::Any)
            .match_header(
                "authorization",
                Matcher::Regex("Credential=key/".to_string()),
            )
            .create_async()
            .await;
        let file_io = FileIOBuilder::new("s3")
            .with_extension(CustomAwsCredentialLoader::new(ScriptedProvider::new(
                |load| match load {
                    0 | 1 => Err(reqsign_core::Error::rate_limited("Throttling")),
                    _ => Ok(Some(AwsCredential {
                        access_key_id: "key".to_string(),
                        secret_access_key: "secret".to_string(),
                        session_token: None,
                        expires_in: None,
                    })),
                },
            )))
            .with_props([
                (S3_ENDPOINT, server.url()),
                (S3_REGION, "us-east-1".to_string()),
            ])
            .build()
            .unwrap();

        assert!(file_io.exists("s3://bucket/key").await.unwrap());
        head.assert_async().await;
    }

    /// Loads once through a `RetryingCredentialProvider` and returns how often `inner` was asked.
    async fn loads_until_given_up(
        script: fn(usize) -> reqsign_core::Result<Option<AwsCredential>>,
        retry_no_credential: bool,
    ) -> usize {
        let inner = Arc::new(ScriptedProvider::new(script));
        let provider = RetryingCredentialProvider {
            inner: inner.clone(),
            retry_no_credential,
        };
        let _ = provider.provide_credential(&Context::new()).await;
        inner.loads.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn test_permanent_failure_is_not_retried() {
        let denied = |_| Err(reqsign_core::Error::permission_denied("AccessDenied"));
        assert_eq!(loads_until_given_up(denied, true).await, 1);
        assert_eq!(loads_until_given_up(|_| Ok(None), false).await, 1);
        assert_eq!(loads_until_given_up(|_| Ok(None), true).await, 4);
    }

    #[test]
    fn test_which_setups_get_the_retry() {
        let no_env = StaticEnv {
            home_dir: None,
            envs: HashMap::new(),
        };
        let wrapped = |mut cfg: S3Config, loader: Option<CustomAwsCredentialLoader>| {
            retrying_credential_provider(&mut cfg, &loader, &no_env).is_some()
        };
        let loader = CustomAwsCredentialLoader::new(ScriptedProvider::new(|_| Ok(None)));
        let mut static_key = S3Config::default();
        static_key.access_key_id = Some("key".to_string());
        static_key.secret_access_key = Some("secret".to_string());
        let mut role_arn = S3Config::default();
        role_arn.role_arn = Some("arn:aws:iam::123456789012:role/test".to_string());
        let web_identity = StaticEnv {
            home_dir: None,
            envs: HashMap::from([
                ("AWS_ROLE_ARN".to_string(), "arn".to_string()),
                (
                    "AWS_WEB_IDENTITY_TOKEN_FILE".to_string(),
                    "/token".to_string(),
                ),
            ]),
        };
        let retries_no_credential = |env: &StaticEnv| {
            retrying_credential_provider(&mut S3Config::default(), &None, env)
                .unwrap()
                .retry_no_credential
        };

        assert!(retries_no_credential(&web_identity));
        assert!(!retries_no_credential(&no_env));
        assert!(wrapped(S3Config::default(), None));
        assert!(wrapped(static_key.clone(), Some(loader)));
        assert!(!wrapped(static_key, None));
        assert!(!wrapped(role_arn, None));
    }

    /// Loads from the default setup with `envs` and checks how often it asks the instance metadata
    /// service and the container credentials endpoint.
    async fn assert_other_identity_requests(envs: &[(&str, &str)], expected: usize) {
        let mut server = Server::new_async().await;
        let metadata_token = server
            .mock("PUT", "/latest/api/token")
            .with_status(500)
            .expect(expected)
            .create_async()
            .await;
        let container = server
            .mock("GET", "/container")
            .with_status(500)
            .expect(expected)
            .create_async()
            .await;
        let url = server.url();
        let container_url = format!("{url}/container");
        let env = StaticEnv {
            home_dir: None,
            envs: envs
                .iter()
                .chain(&[
                    ("AWS_EC2_METADATA_SERVICE_ENDPOINT", url.as_str()),
                    ("AWS_CONTAINER_CREDENTIALS_FULL_URI", container_url.as_str()),
                ])
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
        };
        let provider = retrying_credential_provider(&mut S3Config::default(), &None, &env).unwrap();
        let ctx = Context::new()
            .with_http_send(HttpTransporter::default())
            .with_env(env);

        let _ = provider.provide_credential(&ctx).await;
        metadata_token.assert_async().await;
        container.assert_async().await;
    }

    #[tokio::test]
    async fn test_failed_web_identity_does_not_fall_back_to_another_identity() {
        // The context has no file reader, so reading the token fails.
        let web_identity = [
            ("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/test"),
            ("AWS_WEB_IDENTITY_TOKEN_FILE", "/token"),
        ];
        assert_other_identity_requests(&web_identity, 0).await;
        assert_other_identity_requests(&[], 1).await;
    }
}

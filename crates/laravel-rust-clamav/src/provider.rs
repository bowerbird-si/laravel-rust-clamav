//! The service provider. PHP: `Sunspikes\ClamavValidator\ClamavValidatorServiceProvider`.

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::{ClamAvClient, ClamAvConfig};

/// Registers the `clamav` configuration section and [`ClamAvClient`] singleton.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_clamav::ClamAvServiceProvider;
///
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(ClamAvServiceProvider::new());
/// });
/// ```
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct ClamAvServiceProvider;

impl ClamAvServiceProvider {
    /// Creates the service provider.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ServiceProvider for ClamAvServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|app: Container| async move {
            let config = app.config().section::<ClamAvConfig>().clone();
            ClamAvClient::new(config).map_err(|error| laravel::abort_with(500, error.to_string()))
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<ClamAvConfig>();
        config
            .validate()
            .map_err(|error| laravel::abort_with(500, error.to_string()))?;
        app.resolve::<ClamAvClient>().await?;
        Ok(())
    }
}

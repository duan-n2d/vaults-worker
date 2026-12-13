'use strict';

SwaggerUIBundle({
  dom_id: '#swagger-ui',
  url: '/openapi.json',
  presets: [SwaggerUIBundle.presets.apis],
  layout: 'BaseLayout',
  deepLinking: true,
  docExpansion: 'none',
  defaultModelsExpandDepth: -1,
  validatorUrl: null,
  queryConfigEnabled: false,
  persistAuthorization: false,
  requestSnippetsEnabled: false,
  supportedSubmitMethods: ['get', 'put', 'delete'],
  // Swagger's legacy cURL component includes the Authorization header. Do not render it.
  plugins: [() => ({ wrapComponents: { curl: () => () => null } })],
  requestInterceptor(request) {
    const target = new URL(request.url, window.location.origin);
    if (target.origin !== window.location.origin ||
        !(target.pathname === '/openapi.json' || target.pathname === '/health' ||
          target.pathname === '/v1/vault' ||
          target.pathname === '/v1/secrets' || target.pathname.startsWith('/v1/secrets/') ||
          /^\/v1\/vaults\/[a-z0-9][a-z0-9_-]{0,31}\/secrets(\/.*)?$/.test(target.pathname))) {
      throw new Error('Swagger UI can only send requests to the same-origin Vaults API.');
    }
    request.credentials = 'omit';
    request.redirect = 'error';
    return request;
  },
});

// Starts Swagger UI on this gateway's own OpenAPI document. Kept as a separate file (not inline) so
// the page works under a strict Content-Security-Policy.
(async function () {
  var res = await fetch('/api/openapi.json', { cache: 'no-cache' });
  var spec = await res.json();
  var ui = SwaggerUIBundle({
    spec: spec,
    dom_id: '#swagger-ui',
    deepLinking: true,
    persistAuthorization: false,
    tryItOutEnabled: false,
    oauth2RedirectUrl: window.location.origin + '/apidocs/oauth2-redirect.html',
    presets: [SwaggerUIBundle.presets.apis],
    layout: 'BaseLayout'
  });
  // A public client id (no secret) for the Authorize dialog's PKCE flow, when the operator set one.
  ui.initOAuth({ clientId: spec['x-swagger-client-id'] || '', usePkceWithAuthorizationCodeGrant: true });
})();

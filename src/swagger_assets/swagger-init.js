"use strict";

const container = document.getElementById("swagger-ui");
const ui = SwaggerUIBundle({
    dom_id: "#swagger-ui",
    layout: "BaseLayout",
    url: container.dataset.openapiUrl,
    deepLinking: true,
    oauth2RedirectUrl: new URL(container.dataset.oauthRedirectUrl, window.location.origin).href,
    validatorUrl: null,
});
ui.initOAuth(JSON.parse(container.dataset.oauth));

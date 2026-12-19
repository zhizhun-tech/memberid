SwaggerUIBundle({
  dom_id: "#swagger-ui",
  url: "./openapi.json",
  validatorUrl: null,
  queryConfigEnabled: false,
  persistAuthorization: false,
  supportedSubmitMethods: [],
  plugins: [() => ({
    components: { authorizeBtn: () => null, authorizeOperationBtn: () => null },
  })],
})

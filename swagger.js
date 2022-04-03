export default {
  routePrefix: '/documentation',
  exposeRoute: true,
  hideUntagged: true,
  swagger: {
    info: {
      title: 'Rizzo API',
      description: 'A Friendly Remote Access Trojan',
      version: '1.0.0'
    },
    externalDocs: {
      url: 'https://github.com/fastify/fastify-swagger',
      description: 'Find more info here'
    },
    host: 'yourservernamehere',
    schemes: ['https'],
    consumes: ['application/json'],
    produces: ['application/json'],
    components: {
      securitySchemes: {
          cookieAuth: {
          type: 'apiKey',
          in: 'cookie',
          name: 'admin_cookie'
        }
      }
    }
  }
}

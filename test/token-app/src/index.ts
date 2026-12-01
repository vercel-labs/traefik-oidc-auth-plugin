import { serve } from '@hono/node-server'
import { Hono } from 'hono'
import { getVercelOidcToken } from '@vercel/functions/oidc'

const app = new Hono()

app.get('/token', async (c) => {
  const audienceParam = c.req.query('audience')
  const token =
    audienceParam === 'default'
      ? await getVercelOidcToken()
      : await getVercelOidcToken({
          audience: audienceParam || 'traefik-vercel-auth:ci',
        })
  return c.text(token)
})

export default app

if (!process.env.VERCEL) {
  const port = Number(process.env.PORT ?? 3000)
  serve({ fetch: app.fetch, port }, (info) => {
    console.log(`Listening on http://localhost:${info.port}`)
  })
}

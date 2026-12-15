import assert from 'node:assert/strict';
import { test } from 'node:test';
import handler, {
  createShopeeDiagnosticFingerprint,
  createProxyHandler,
  extractAmazonProductUrlFromHtml,
  extractMagaluProductUrlFromHtml,
  extractShopeeUrlFromHtml,
  maskShopeeDiagnosticUrl,
  sanitizeShopeeDiagnosticMessage
} from './proxy.js';

const productUrl =
  'https://shopee.com.br/opaanlp/402093902/23793620725?__mobile__=1&x=1';

function createResponseRecorder() {
  return {
    headers: {},
    statusCode: undefined,
    payload: undefined,
    setHeader(name, value) {
      this.headers[name.toLowerCase()] = value;
      return this;
    },
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(value) {
      this.payload = value;
      return this;
    },
    send(value) {
      this.payload = value;
      return this;
    },
    end() {
      return this;
    }
  };
}

async function withProxySecret(value, run) {
  const previous = process.env.PROXY_SECRET;
  if (value === undefined) delete process.env.PROXY_SECRET;
  else process.env.PROXY_SECRET = value;
  try {
    await run();
  } finally {
    if (previous === undefined) delete process.env.PROXY_SECRET;
    else process.env.PROXY_SECRET = previous;
  }
}

test('Proxy BR diagnostic helpers match the app HMAC vector and redact IDs and URLs', async () => {
  await withProxySecret('diag-test-secret', async () => {
    assert.equal(
      createShopeeDiagnosticFingerprint('123456789', '987654321'),
      'hmac-sha256:v1:ba05374bf4775668'
    );
    assert.equal(
      maskShopeeDiagnosticUrl('https://shopee.com.br/opaanlp/123456789/987654321?token=private'),
      'shopee.com.br/opaanlp/:id/:id'
    );
    assert.equal(
      sanitizeShopeeDiagnosticMessage('HTTP 403 https://shopee.com.br/item/123456789?token=private shopId=123456789 itemId=987654321 token=private user@example.com'),
      'http_403'
    );
  });
  await withProxySecret(undefined, async () => {
    assert.equal(createShopeeDiagnosticFingerprint('123456789', '987654321'), undefined);
  });
});

test('Shopee exact-item 403 logs safe upstream details and preserves the HTTP response envelope', async () => {
  const shopId = '123456789';
  const itemId = '987654321';
  const upstreamBody = JSON.stringify({
    error: {
      code: 'ACCESS_BLOCKED',
      message: 'Blocked itemId=987654321 at https://shopee.com.br/item/123456789?token=hidden user@example.com'
    }
  });
  const originalWarn = console.warn;
  const previousSecret = process.env.PROXY_SECRET;
  const warnings = [];
  process.env.PROXY_SECRET = 'diag-test-secret';
  console.warn = (...args) => { warnings.push(args); };
  const proxy = createProxyHandler({
    lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    fetch: async () => new Response(upstreamBody, {
      status: 403,
      headers: { 'content-type': 'application/json; charset=utf-8' }
    })
  });
  const res = createResponseRecorder();
  try {
    await proxy({
      method: 'GET',
      query: { resource: 'shopee-item', shopid: shopId, itemid: itemId }
    }, res);

    assert.equal(res.statusCode, 200);
    assert.equal(res.payload.status, 403);
    assert.equal(res.payload.contentType, 'application/json; charset=utf-8');
    assert.equal(res.payload.body, upstreamBody);
    const diagnostic = warnings.find(([message]) =>
      message === '[proxy-br] Shopee exact-item upstream response'
    );
    assert.ok(diagnostic);
    assert.deepEqual(diagnostic[1], {
      stage: 'exactItem',
      upstreamStatus: 403,
      contentType: 'application/json',
      upstreamUrl: 'shopee.com.br/api/v4/item/get',
      idFingerprint: 'hmac-sha256:v1:ba05374bf4775668',
      bodyType: 'json',
      responseKeys: ['error'],
      errors: [{
        code: 'ACCESS_BLOCKED',
        message: 'access_denied'
      }]
    });
    const diagnosticText = JSON.stringify(diagnostic);
    assert.doesNotMatch(diagnosticText, /987654321|123456789|token=hidden|user@example\.com/);
  } finally {
    console.warn = originalWarn;
    if (previousSecret === undefined) delete process.env.PROXY_SECRET;
    else process.env.PROXY_SECRET = previousSecret;
  }
});

test('Shopee API route accepts and forwards the exact authenticated relay contract', async () => {
  const apiUrl = 'https://open-api.affiliate.shopee.com.br/graphql';
  const authorization = `SHA256 Credential=tenant-app, Timestamp=1797150000, Signature=${'a'.repeat(64)}`;
  const requests = [];
  const shopeeProxy = createProxyHandler({
    fetch: async (input, init) => {
      requests.push({ url: String(input), init });
      return Response.json({ data: { ok: true } });
    }
  });

  await withProxySecret('shared-proxy-secret', async () => {
    for (const query of [
      'mutation { generateShortLink(input: { originUrl: "https://shopee.com.br/product/123/456" }) { shortLink } }',
      'query { productOfferV2(keyword: "456", sortType: 2, page: 1, limit: 20) { nodes { itemId } } }'
    ]) {
      const body = JSON.stringify({ query });
      const res = createResponseRecorder();
      await shopeeProxy({
        method: 'POST',
        headers: { 'x-proxy-secret': 'shared-proxy-secret' },
        body: { resource: 'shopee-api', url: apiUrl, body, authorization }
      }, res);

      assert.equal(res.statusCode, 200);
      assert.equal(res.payload.status, 200);
      assert.equal(res.payload.body, '{"data":{"ok":true}}');
    }
  });

  assert.equal(requests.length, 2);
  for (const request of requests) {
    assert.equal(request.url, apiUrl);
    assert.equal(request.init.method, 'POST');
    const headers = new Headers(request.init.headers);
    assert.equal(headers.get('content-type'), 'application/json');
    assert.equal(headers.get('authorization'), authorization);
    assert.equal(new Headers(request.init.headers).get('x-proxy-secret'), null);
  }
  assert.deepEqual(JSON.parse(String(requests[0].init.body)), {
    query: 'mutation { generateShortLink(input: { originUrl: "https://shopee.com.br/product/123/456" }) { shortLink } }'
  });
});

test('authenticated Mercado Livre proxy rejects missing or invalid shared secret', async () => {
  const originalFetch = globalThis.fetch;
  let fetchCalls = 0;
  globalThis.fetch = async () => {
    fetchCalls += 1;
    return new Response('unexpected');
  };
  try {
    await withProxySecret(undefined, async () => {
      const unconfiguredResponse = createResponseRecorder();
      await handler({
        method: 'POST',
        headers: {},
        body: {
          url: 'https://www.mercadolivre.com.br/affiliate-program/api/v2/affiliates/linkbuilder',
          method: 'GET'
        }
      }, unconfiguredResponse);
      assert.equal(unconfiguredResponse.statusCode, 503);
    });

    await withProxySecret('expected-secret', async () => {
      const missingSecretResponse = createResponseRecorder();
      await handler({
        method: 'POST',
        headers: {},
        body: {
          url: 'https://www.mercadolivre.com.br/affiliate-program/api/v2/affiliates/linkbuilder',
          method: 'GET'
        }
      }, missingSecretResponse);
      assert.equal(missingSecretResponse.statusCode, 401);
      assert.deepEqual(missingSecretResponse.payload, { error: 'unauthorized' });

      const wrongSecretResponse = createResponseRecorder();
      await handler({
        method: 'POST',
        headers: { 'x-proxy-secret': 'wrong-secret' },
        body: {
          url: 'https://www.mercadolivre.com.br/affiliate-program/api/v2/affiliates/linkbuilder',
          method: 'GET'
        }
      }, wrongSecretResponse);
      assert.equal(wrongSecretResponse.statusCode, 401);
      assert.equal(fetchCalls, 0);
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('authenticated Mercado Livre proxy validates target hosts and HTTP methods', async () => {
  const originalFetch = globalThis.fetch;
  let fetchCalls = 0;
  globalThis.fetch = async () => {
    fetchCalls += 1;
    return new Response('unexpected');
  };
  try {
    await withProxySecret('test-secret', async () => {
      for (const payload of [
        {
          url: 'https://mercadolivre.com.br.attacker.example/affiliate',
          method: 'GET'
        },
        {
          url: 'https://api.mercadolibre.com/sites/MLB/search',
          method: 'GET'
        },
        {
          url: 'https://www.mercadolivre.com.br/affiliate',
          method: 'PUT'
        }
      ]) {
        const res = createResponseRecorder();
        await handler({
          method: 'POST',
          headers: { 'x-proxy-secret': 'test-secret' },
          body: payload
        }, res);
        assert.equal(res.statusCode, 400);
      }
      assert.equal(fetchCalls, 0);
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('authenticated Mercado Livre proxy forwards GET headers and returns status, Set-Cookie, and body', async () => {
  const originalFetch = globalThis.fetch;
  let upstreamRequest;
  globalThis.fetch = async (input, init) => {
    upstreamRequest = { url: String(input), init };
    return new Response('<meta name="csrf-token" content="csrf-value">', {
      status: 200,
      headers: {
        'content-type': 'text/html',
        'set-cookie': 'sid=refreshed; Path=/; HttpOnly'
      }
    });
  };
  try {
    await withProxySecret('test-secret', async () => {
      const res = createResponseRecorder();
      await handler({
        method: 'POST',
        headers: { 'x-proxy-secret': 'test-secret' },
        body: {
          url: 'https://www.mercadolivre.com.br/affiliate-program/api/v2/affiliates/linkbuilder',
          method: 'GET',
          headers: {
            cookie: 'ssid=session-cookie',
            accept: 'text/html,application/json',
            'user-agent': 'test-agent',
            ignored: 'must-not-forward'
          }
        }
      }, res);

      assert.equal(res.statusCode, 200);
      assert.equal(upstreamRequest.url,
        'https://www.mercadolivre.com.br/affiliate-program/api/v2/affiliates/linkbuilder');
      assert.equal(upstreamRequest.init.method, 'GET');
      assert.equal(upstreamRequest.init.redirect, 'manual');
      assert.deepEqual(Object.fromEntries(new Headers(upstreamRequest.init.headers)), {
        accept: 'text/html,application/json',
        cookie: 'ssid=session-cookie',
        'user-agent': 'test-agent'
      });
      assert.equal(res.payload.status, 200);
      assert.match(res.payload.body, /csrf-value/);
      assert.deepEqual(res.payload.setCookie, ['sid=refreshed; Path=/; HttpOnly']);
      assert.equal(res.payload.headers['content-type'], 'text/html');
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('authenticated Mercado Livre proxy forwards createLink POST and preserves upstream error status', async () => {
  const originalFetch = globalThis.fetch;
  let upstreamRequest;
  globalThis.fetch = async (input, init) => {
    upstreamRequest = { url: String(input), init };
    return new Response('forbidden', {
      status: 403,
      headers: { 'content-type': 'text/plain', 'x-csrf-token': 'next-csrf' }
    });
  };
  try {
    await withProxySecret('test-secret', async () => {
      const body = JSON.stringify({
        urls: ['https://www.mercadolivre.com.br/p/MLB123456'],
        tag: 'affiliate-tag'
      });
      const res = createResponseRecorder();
      await handler({
        method: 'POST',
        headers: { 'x-proxy-secret': 'test-secret' },
        body: {
          url: 'https://www.mercadolivre.com.br/affiliate-program/api/v2/affiliates/createLink',
          method: 'POST',
          headers: {
            cookie: 'ssid=session-cookie; sid=refreshed',
            'x-csrf-token': 'csrf-value',
            'user-agent': 'test-agent',
            origin: 'https://www.mercadolivre.com.br',
            referer: 'https://www.mercadolivre.com.br/affiliate-program/',
            accept: 'application/json',
            'content-type': 'application/json'
          },
          body
        }
      }, res);

      assert.equal(res.statusCode, 200);
      assert.equal(upstreamRequest.init.method, 'POST');
      assert.equal(upstreamRequest.init.body, body);
      const headers = new Headers(upstreamRequest.init.headers);
      assert.equal(headers.get('cookie'), 'ssid=session-cookie; sid=refreshed');
      assert.equal(headers.get('x-csrf-token'), 'csrf-value');
      assert.equal(headers.get('origin'), 'https://www.mercadolivre.com.br');
      assert.equal(res.payload.status, 403);
      assert.equal(res.payload.body, 'forbidden');
      assert.equal(res.payload.headers['x-csrf-token'], 'next-csrf');
      assert.deepEqual(res.payload.setCookie, []);
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

const fixtures = [
  [
    'CONFIG.httpUrl escaped in JavaScript',
    String.raw`<script>var CONFIG={httpUrl:"https:\/\/shopee.com.br\/opaanlp\/402093902\/23793620725?__mobile__=1\u0026x=1"};</script>`,
    productUrl
  ],
  [
    'og:url',
    '<meta property="og:url" content="https://shopee.com.br/product/402093902/23793620725">',
    'https://shopee.com.br/product/402093902/23793620725'
  ],
  [
    'canonical link',
    '<link rel="canonical" href="https://shopee.com.br/product/402093902/23793620725">',
    'https://shopee.com.br/product/402093902/23793620725'
  ],
  [
    'meta refresh',
    '<meta http-equiv="refresh" content="0; url=https://shopee.com.br/opaanlp/402093902/23793620725">',
    'https://shopee.com.br/opaanlp/402093902/23793620725'
  ],
  [
    'URL escaped in JSON',
    String.raw`<script>{"url":"https:\/\/shopee.com.br\/product\/402093902/23793620725"}</script>`,
    'https://shopee.com.br/product/402093902/23793620725'
  ],
  [
    'HTML ampersand entity',
    '<meta property="og:url" content="https://shopee.com.br/product/402093902/23793620725?a=1&amp;b=2">',
    'https://shopee.com.br/product/402093902/23793620725?a=1&b=2'
  ]
];

for (const [description, html, expected] of fixtures) {
  test(`extracts product URL from ${description}`, () => {
    assert.equal(extractShopeeUrlFromHtml(html), expected);
  });
}

test('rejects Shopee home page and short URL', () => {
  assert.equal(
    extractShopeeUrlFromHtml('<meta property="og:url" content="https://shopee.com.br/">'),
    null
  );
  assert.equal(
    extractShopeeUrlFromHtml('<meta property="og:url" content="https://s.shopee.com.br/abc">'),
    null
  );
});

test('returns null when the page contains no product URL', () => {
  assert.equal(extractShopeeUrlFromHtml('<html><body>No product link</body></html>'), null);
});

test('extracts Amazon product URLs from og:url and canonical metadata', () => {
  assert.equal(
    extractAmazonProductUrlFromHtml(
      '<meta property="og:url" content="https://www.amazon.com.br/dp/B0ABCDEFGH?ref_=share">'
    ),
    'https://www.amazon.com.br/dp/B0ABCDEFGH?ref_=share'
  );
  assert.equal(
    extractAmazonProductUrlFromHtml(
      '<link rel="canonical" href="https://www.amazon.com.br/gp/product/B0ABCDEFGH">'
    ),
    'https://www.amazon.com.br/gp/product/B0ABCDEFGH'
  );
  assert.equal(
    extractAmazonProductUrlFromHtml(
      '<meta property="og:url" content="https://www.amazon.com/dp/B0ABCDEFGH">'
    ),
    'https://www.amazon.com/dp/B0ABCDEFGH'
  );
});

test('extracts escaped Amazon product URLs from scripts', () => {
  assert.equal(
    extractAmazonProductUrlFromHtml(
      String.raw`<script>{"url":"https:\/\/www.amazon.com.br\/dp\/B0ABCDEFGH?tag=old-20\u0026ref_=share"}</script>`
    ),
    'https://www.amazon.com.br/dp/B0ABCDEFGH?tag=old-20&ref_=share'
  );
});

test('rejects Amazon home pages and short links as product URLs', () => {
  assert.equal(
    extractAmazonProductUrlFromHtml('<meta property="og:url" content="https://www.amazon.com.br/">'),
    null
  );
  assert.equal(
    extractAmazonProductUrlFromHtml('<meta property="og:url" content="https://amzn.to/3example">'),
    null
  );
  assert.equal(
    extractAmazonProductUrlFromHtml('<html><body>No product link</body></html>'),
    null
  );
  assert.equal(
    extractAmazonProductUrlFromHtml(
      '<meta property="og:url" content="https://www.amazon.com.br/s?k=fone">'
    ),
    null
  );
});

test('Amazon proxy preserves HTML beyond 1 MB for product metadata parsing', async () => {
  const html = `<html><body>${' '.repeat(1_050_000)}
    <span id="productTitle">Amazon Echo Dot</span>
    <span class="a-price-whole">349</span>
    <span class="a-price-fraction">90</span>
    <img id="landingImage" data-old-hires="https://m.media-amazon.com/images/I/echo-dot-large.jpg">
  </body></html>`;
  const proxy = createProxyHandler({
    fetch: async () => new Response(html, {
      status: 200,
      headers: { 'content-type': 'text/html' }
    })
  });
  const res = createResponseRecorder();

  await proxy({
    method: 'GET',
    query: { url: 'https://www.amazon.com.br/dp/B0ABCDEFGH' }
  }, res);

  assert.equal(res.statusCode, 200);
  assert.ok(res.payload.amazonHtml.length > 1_024 * 1024);
  assert.match(res.payload.amazonHtml, /a-price-whole/);
  assert.match(res.payload.amazonHtml, /data-old-hires/);
});

test('Amazon proxy returns structured price and image metadata from modern HTML', async () => {
  const html = `<html><body>
    <span id="productTitle">Amazon Echo Dot</span>
    <div id="corePriceDisplay_desktop_feature_div">
      <span class="a-price-whole">349</span>
      <span class="a-price-fraction">90</span>
    </div>
    <img id="landingImage" src="https://m.media-amazon.com/images/I/placeholder.jpg" data-old-hires="https://m.media-amazon.com/images/I/echo-dot-large.jpg">
  </body></html>`;
  const proxy = createProxyHandler({
    fetch: async () => new Response(html, {
      status: 200,
      headers: { 'content-type': 'text/html' }
    })
  });
  const res = createResponseRecorder();

  await proxy({
    method: 'GET',
    query: { url: 'https://www.amazon.com.br/dp/B0ABCDEFGH' }
  }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.payload.amazonMetadata.title, 'Amazon Echo Dot');
  assert.equal(res.payload.amazonMetadata.price, 'R$ 349,90');
  assert.equal(res.payload.amazonMetadata.imageUrl, 'https://m.media-amazon.com/images/I/echo-dot-large.jpg');
  assert.doesNotMatch(JSON.stringify(res.payload.amazonMetadata), /B0ABCDEFGH|placeholder\.jpg/);
});

test('Amazon short-link proxy refuses homepage and alias fallbacks as final product URLs', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(
    '<meta property="og:url" content="https://amzn.to/3example">',
    { status: 200, headers: { 'content-type': 'text/html' } }
  );
  let responseStatus;
  let payload;
  const res = {
    setHeader() {},
    status(code) {
      responseStatus = code;
      return this;
    },
    json(value) {
      payload = value;
      return this;
    },
    end() { return this; }
  };

  try {
    await handler({
      method: 'GET',
      query: { url: 'https://amzlink.to/oferta' }
    }, res);
    assert.equal(responseStatus, 422);
    assert.deepEqual(payload, {
      error: 'could not extract a final Amazon product URL',
      code: 'AMAZON_SHORT_LINK_UNRESOLVED',
      stage: 'proxy_response_parse'
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('resolves Amazon short-link aliases through the proxy', async () => {
  const originalFetch = globalThis.fetch;
  const productUrl = 'https://www.amazon.com.br/dp/B0ABCDEFGH';
  globalThis.fetch = async (input) => {
    const requestUrl = new URL(String(input));
    assert.ok([
      'amzlink.to', 'amzlink.com', 'link.amazon', 'link.amazon.com', 'link.amazon.com.br'
    ].includes(requestUrl.hostname));
    return new Response(
      `<meta property="og:url" content="${productUrl}">`,
      { status: 200, headers: { 'content-type': 'text/html' } }
    );
  };

  try {
    for (const host of [
      'amzlink.to', 'amzlink.com', 'link.amazon', 'link.amazon.com', 'link.amazon.com.br'
    ]) {
      let payload;
      const res = {
        setHeader() {},
        status(code) {
          assert.equal(code, 200);
          return this;
        },
        json(value) {
          payload = value;
          return this;
        },
        end() {
          return this;
        }
      };
      await handler({
        method: 'GET',
        query: { url: `https://${host}/example` }
      }, res);
      assert.equal(payload.debug_url, productUrl);
      assert.equal(payload.shopeeHTTP, 200);
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('Amazon proxy reports redirect limit with its exact stage', async () => {
  const proxy = createProxyHandler({
    fetch: async () => new Response(null, {
      status: 302,
      headers: { location: 'https://www.amazon.com.br/dp/B0ABCDEFGH' }
    })
  });
  const res = createResponseRecorder();

  await proxy({
    method: 'GET',
    query: { url: 'https://amzn.to/example' }
  }, res);

  assert.equal(res.statusCode, 502);
  assert.equal(res.payload.code, 'AMAZON_REDIRECT_LIMIT');
  assert.equal(res.payload.stage, 'fetchShopeePage');
  assert.equal(res.payload.error, 'Amazon redirect limit exceeded');
});

test('Amazon proxy recovers from missing body reader and preserves empty-body failure', async () => {
  const requestedUrls = [];
  const proxy = createProxyHandler({
    fetch: async (input) => {
      requestedUrls.push(new URL(String(input)).toString());
      return new Response(null, {
        status: 200,
        headers: { 'content-type': 'text/html' }
      });
    }
  });
  const res = createResponseRecorder();

  await proxy({
    method: 'GET',
    query: { url: 'https://www.amazon.com.br/dp/B0ABCDEFGH' }
  }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.payload.code, 'AMAZON_EMPTY_BODY');
  assert.equal(res.payload.stage, 'readHtml');
  assert.equal(res.payload.error, 'Amazon upstream response body is empty');
  assert.equal(requestedUrls.length, 3);
  assert.ok(requestedUrls.every((url) => new URL(url).hostname.endsWith('amazon.com.br')));
});

test('Amazon proxy recovers a blocked product URL through the canonical ASIN URL', async () => {
  const requestedPaths = [];
  const productHtml = `<html><head><meta property="og:image" content="https://m.media-amazon.com/images/I/product.jpg"></head><body><span id="productTitle">Recovered product</span>${' '.repeat(2_100)}</body></html>`;
  const proxy = createProxyHandler({
    fetch: async (input) => {
      const url = new URL(String(input));
      requestedPaths.push(`${url.pathname}${url.search}`);
      if (url.pathname === '/dp/B0ABCDEFGH') {
        return new Response('<html><body>Robot Check</body></html>', {
          status: 503,
          headers: { 'content-type': 'text/html' }
        });
      }
      if (url.pathname === '/gp/product/B0ABCDEFGH') {
        return new Response(productHtml, {
          status: 200,
          headers: { 'content-type': 'text/html' }
        });
      }
      throw new Error('unexpected Amazon route');
    }
  });
  const res = createResponseRecorder();

  await proxy({
    method: 'GET',
    query: { url: 'https://www.amazon.com.br/dp/B0ABCDEFGH' }
  }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.payload.shopeeHTTP, 200);
  assert.equal(res.payload.debug_url, 'https://www.amazon.com.br/gp/product/B0ABCDEFGH');
  assert.equal(res.payload.amazonHtml, productHtml);
  assert.deepEqual(requestedPaths, ['/dp/B0ABCDEFGH', '/gp/product/B0ABCDEFGH']);
  assert.equal(res.payload.code, undefined);
});

test('Amazon proxy searches by ASIN and fetches the discovered product URL through the proxy', async () => {
  const requestedUrls = [];
  const productUrl = 'https://www.amazon.com.br/gp/aw/d/B0ABCDEFGH';
  const productHtml = `<html><head><meta property="og:image" content="https://m.media-amazon.com/images/I/product.jpg"></head><body><span id="productTitle">Recovered from ASIN search</span>${' '.repeat(2_100)}</body></html>`;
  const proxy = createProxyHandler({
    fetch: async (input) => {
      const url = new URL(String(input));
      requestedUrls.push(url.toString());
      if (url.pathname === '/dp/B0ABCDEFGH' || url.pathname === '/gp/product/B0ABCDEFGH') {
        return new Response('<html><body>Access Denied</body></html>', {
          status: 503,
          headers: { 'content-type': 'text/html' }
        });
      }
      if (url.pathname === '/s' && url.searchParams.get('k') === 'B0ABCDEFGH') {
        return new Response(`<html><body><a href="${productUrl}">Product</a>${' '.repeat(2_100)}</body></html>`, {
          status: 200,
          headers: { 'content-type': 'text/html' }
        });
      }
      if (url.toString() === productUrl) {
        return new Response(productHtml, {
          status: 200,
          headers: { 'content-type': 'text/html' }
        });
      }
      throw new Error('unexpected Amazon route');
    }
  });
  const res = createResponseRecorder();

  await proxy({
    method: 'GET',
    query: { url: 'https://www.amazon.com.br/dp/B0ABCDEFGH' }
  }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.payload.debug_url, productUrl);
  assert.equal(res.payload.amazonHtml, productHtml);
  assert.deepEqual(requestedUrls.map((value) => new URL(value).hostname), [
    'www.amazon.com.br',
    'www.amazon.com.br',
    'www.amazon.com.br',
    'www.amazon.com.br'
  ]);
  assert.ok(requestedUrls.some((value) => new URL(value).pathname === '/s'));
});

test('Amazon proxy retains usable HTML when the upstream stream fails mid-read', async () => {
  const requestedPaths = [];
  const partialHtml = `<html><head><meta property="og:image" content="https://m.media-amazon.com/images/I/product.jpg"></head><body><span id="productTitle">Partial stream product</span>${' '.repeat(2_100)}`;
  const proxy = createProxyHandler({
    fetch: async (input) => {
      const url = new URL(String(input));
      requestedPaths.push(`${url.pathname}${url.search}`);
      if (url.pathname === '/dp/B0ABCDEFGH') {
        let chunkSent = false;
        return new Response(new ReadableStream({
          pull(controller) {
            if (!chunkSent) {
              chunkSent = true;
              controller.enqueue(Buffer.from(partialHtml));
              return;
            }
            controller.error(new Error('simulated socket interruption'));
          }
        }), { status: 200, headers: { 'content-type': 'text/html' } });
      }
      return new Response('<html><body>Robot Check</body></html>', {
        status: 503,
        headers: { 'content-type': 'text/html' }
      });
    }
  });
  const res = createResponseRecorder();

  await proxy({
    method: 'GET',
    query: { url: 'https://www.amazon.com.br/dp/B0ABCDEFGH' }
  }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.payload.code, 'AMAZON_FETCH_EXCEPTION');
  assert.equal(res.payload.stage, 'readHtml');
  assert.ok(res.payload.amazonHtml.includes('Partial stream product'));
  assert.ok(requestedPaths.length > 1);
  assert.ok(requestedPaths.every((pathname) => pathname.includes('B0ABCDEFGH')));
});

test('Amazon proxy reports empty readable HTML in the success envelope', async () => {
  const proxy = createProxyHandler({
    fetch: async () => new Response('', {
      status: 200,
      headers: { 'content-type': 'text/html' }
    })
  });
  const res = createResponseRecorder();

  await proxy({
    method: 'GET',
    query: { url: 'https://www.amazon.com.br/dp/B0ABCDEFGH' }
  }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.payload.code, 'AMAZON_EMPTY_BODY');
  assert.equal(res.payload.stage, 'readHtml');
  assert.equal(res.payload.debug_html_snippet, '');
});

test('Amazon proxy classifies fetch exceptions without exposing internal error text', async () => {
  const proxy = createProxyHandler({
    fetch: async () => { throw new Error('internal URL or transport details'); }
  });
  const res = createResponseRecorder();

  await proxy({
    method: 'GET',
    query: { url: 'https://www.amazon.com.br/dp/B0ABCDEFGH?tag=private' }
  }, res);

  assert.equal(res.statusCode, 502);
  assert.equal(res.payload.code, 'AMAZON_FETCH_EXCEPTION');
  assert.equal(res.payload.stage, 'fetchShopeePage');
  assert.equal(res.payload.error, 'Amazon upstream request failed');
  assert.doesNotMatch(JSON.stringify(res.payload), /internal URL|tag=private|B0ABCDEFGH/);
});

test('resolves amzn.divulgador.link and preserves encoded Amazon query characters', async () => {
  const originalFetch = globalThis.fetch;
  const shortUrl =
    'https://amzn.divulgador.link/offer?target=https%3A%2F%2Famazon.com.br%2Fdp%2FB0ABCDEFGH%3Fref%3Dsocial%26x%3D1&campaign=caf%C3%A9%20%26%20frete';
  const destinationUrl =
    'https://www.amazon.com.br/dp/B0ABCDEFGH?ref_=share%20link&campaign=caf%C3%A9%20%26%20livros&note=tea%2Bcoffee';
  const encodedDestinationForHtml = destinationUrl.replaceAll('&', '&amp;');
  const requestedUrls = [];
  globalThis.fetch = async (input) => {
    const requestUrl = new URL(String(input));
    requestedUrls.push(requestUrl);
    assert.equal(requestUrl.hostname, 'amzn.divulgador.link');
    assert.equal(requestUrl.searchParams.get('target'),
      'https://amazon.com.br/dp/B0ABCDEFGH?ref=social&x=1');
    return new Response(
      `<meta property="og:url" content="${encodedDestinationForHtml}">`,
      { status: 200, headers: { 'content-type': 'text/html' } }
    );
  };
  let responseStatus = 0;
  let payload;
  const res = {
    setHeader() {},
    status(code) {
      responseStatus = code;
      return this;
    },
    json(value) {
      payload = value;
      return this;
    },
    end() {
      return this;
    }
  };

  try {
    await handler({ method: 'GET', query: { url: shortUrl } }, res);
    assert.equal(responseStatus, 200);
    assert.equal(payload.debug_url, destinationUrl);
    assert.equal(requestedUrls.length, 1);
    assert.equal(requestedUrls[0].toString(), new URL(shortUrl).toString());
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('rejects subdomains of the exact amzn.divulgador.link alias', async () => {
  const originalFetch = globalThis.fetch;
  let fetchCalls = 0;
  globalThis.fetch = async () => {
    fetchCalls += 1;
    return new Response('unexpected');
  };
  let responseStatus = 0;
  const res = {
    setHeader() {},
    status(code) {
      responseStatus = code;
      return this;
    },
    json() {
      return this;
    }
  };
  try {
    await handler({
      method: 'GET',
      query: { url: 'https://offers.amzn.divulgador.link/example' }
    }, res);
    assert.equal(responseStatus, 400);
    assert.equal(fetchCalls, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('extracts Magalu product URLs from og:url, canonical, and product links', () => {
  const expected = 'https://www.magazineluiza.com.br/p/produto/123';
  assert.equal(
    extractMagaluProductUrlFromHtml(
      `<meta property="og:url" content="${expected}?utm_source=old">`
    ),
    `${expected}?utm_source=old`
  );
  assert.equal(
    extractMagaluProductUrlFromHtml(
      `<link rel="canonical" href="${expected}">`
    ),
    expected
  );
  assert.equal(
    extractMagaluProductUrlFromHtml(
      `<a href="${expected}">Produto</a>`
    ),
    expected
  );
});

test('extracts escaped Magalu product URLs from HTML metadata', () => {
  assert.equal(
    extractMagaluProductUrlFromHtml(
      String.raw`<meta property="og:url" content="https:\/\/www.magazinevoce.com.br\/magazineLoja\/p\/item?x=1\u0026y=2">`
    ),
    'https://www.magazinevoce.com.br/magazineLoja/p/item?x=1&y=2'
  );
});

test('rejects Magalu home pages, short links, and non-Magalu URLs', () => {
  assert.equal(
    extractMagaluProductUrlFromHtml(
      '<meta property="og:url" content="https://www.magazineluiza.com.br/">'
    ),
    null
  );
  assert.equal(
    extractMagaluProductUrlFromHtml(
      '<meta property="og:url" content="https://divulgador.magalu.com/short">'
    ),
    null
  );
  assert.equal(
    extractMagaluProductUrlFromHtml(
      '<a href="https://example.com/p/produto">Produto</a>'
    ),
    null
  );
});

test('Magalu short-link HTML fallback preserves the proxy response shape', async () => {
  const originalFetch = globalThis.fetch;
  const productUrl = 'https://www.magazineluiza.com.br/p/produto/123';
  globalThis.fetch = async () => new Response(
    `<link rel="canonical" href="${productUrl}">`,
    { status: 200, headers: { 'content-type': 'text/html' } }
  );
  let responseStatus = 0;
  let payload;
  const res = {
    setHeader() {},
    status(code) {
      responseStatus = code;
      return this;
    },
    json(value) {
      payload = value;
      return this;
    },
    end() {
      return this;
    }
  };
  try {
    await handler({
      method: 'GET',
      query: { url: 'https://divulgador.magalu.com/short' }
    }, res);
    assert.equal(responseStatus, 200);
    assert.equal(payload.debug_url, productUrl);
    assert.equal(payload.shopeeHTTP, 200);
    assert.ok(Object.hasOwn(payload, 'serverRegion'));
    assert.ok(Object.hasOwn(payload, 'debug_html_snippet'));
    assert.ok(Object.hasOwn(payload, 'imageUrl'));
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('Magalu product proxy normalizes fields from a 403 HTML response without returning HTML', async () => {
  const productUrl = 'https://www.magazineluiza.com.br/p/produto/123?utm_source=tracking-secret';
  const html = `<html><head>
    <meta property="og:image" content="https://a-static.mlcdn.com.br/1200x1200/produto.jpg">
  </head><body>
    <h1>Smart TV 50 polegadas</h1>
    <span class="price-template__text">1.899,90</span>
  </body></html>`;
  const proxy = createProxyHandler({
    lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    fetch: async (input, init) => {
      assert.equal(String(input), productUrl);
      assert.equal(init.redirect, 'manual');
      return new Response(html, {
        status: 403,
        headers: { 'content-type': 'text/html; charset=utf-8' }
      });
    }
  });
  const res = createResponseRecorder();
  await proxy({ method: 'GET', query: { url: productUrl } }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.payload.upstreamStatus, 403);
  assert.equal(res.payload.contentType, 'text/html');
  assert.ok(res.payload.bytes > 0);
  assert.deepEqual(res.payload.metadata, {
    title: 'Smart TV 50 polegadas',
    price: 'R$ 1.899,90',
    oldPrice: null,
    imageUrl: 'https://a-static.mlcdn.com.br/1200x1200/produto.jpg'
  });
  assert.equal(Object.hasOwn(res.payload, 'debug_html_snippet'), false);
  assert.doesNotMatch(JSON.stringify(res.payload), /tracking-secret|utm_source|produtos\.jpg/);
});

test('Magalu proxy normalizes priceSpecification prices without guessing arbitrary text', async () => {
  const productUrl = 'https://www.magazineluiza.com.br/p/produto/123';
  const html = `<script type="application/ld+json">${JSON.stringify({
    '@type': 'Product',
    name: 'Notebook Magalu',
    image: 'https://a-static.mlcdn.com.br/1200x1200/notebook.jpg',
    offers: {
      priceSpecification: { price: '1.899,90', highPrice: '2.499,90', priceCurrency: 'BRL' }
    }
  })}</script>`;
  const proxy = createProxyHandler({
    lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    fetch: async () => new Response(html, {
      status: 403,
      headers: { 'content-type': 'text/html' }
    })
  });
  const res = createResponseRecorder();
  await proxy({ method: 'GET', query: { url: productUrl } }, res);

  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.payload.metadata, {
    title: 'Notebook Magalu',
    price: 'R$ 1.899,90',
    oldPrice: 'R$ 2.499,90',
    imageUrl: 'https://a-static.mlcdn.com.br/1200x1200/notebook.jpg'
  });
});

test('Magalu proxy accepts OneLink redirects but blocks redirects outside the exact allowlist', async () => {
  const productUrl = 'https://www.magazineluiza.com.br/p/produto/123';
  let fetchCalls = 0;
  const proxy = createProxyHandler({
    lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    fetch: async (input) => {
      fetchCalls += 1;
      if (String(input) === 'https://magazineluiza.onelink.me/share-code') {
        return new Response(null, {
          status: 302,
          headers: { location: productUrl }
        });
      }
      return new Response('<h1>Produto</h1>', {
        status: 200,
        headers: { 'content-type': 'text/html' }
      });
    }
  });
  const onelinkResponse = createResponseRecorder();
  await proxy({
    method: 'GET',
    query: { url: 'https://magazineluiza.onelink.me/share-code' }
  }, onelinkResponse);
  assert.equal(onelinkResponse.statusCode, 200);
  assert.equal(fetchCalls, 2);

  fetchCalls = 0;
  const redirectProxy = createProxyHandler({
    lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    fetch: async () => {
      fetchCalls += 1;
      return new Response(null, {
        status: 302,
        headers: { location: 'https://outside.example/redirect?token=private' }
      });
    }
  });
  const blockedResponse = createResponseRecorder();
  await redirectProxy({
    method: 'GET',
    query: { url: productUrl }
  }, blockedResponse);
  assert.equal(blockedResponse.statusCode, 502);
  assert.equal(fetchCalls, 1);
  assert.doesNotMatch(JSON.stringify(blockedResponse.payload), /outside\.example|token=private/);

  fetchCalls = 0;
  const subdomainResponse = createResponseRecorder();
  await redirectProxy({
    method: 'GET',
    query: { url: 'https://evil.magazineluiza.com.br/p/produto/123' }
  }, subdomainResponse);
  assert.equal(subdomainResponse.statusCode, 400);
  assert.equal(fetchCalls, 0);
});

test('Magalu image proxy follows allowed CDN redirects and returns bounded image bytes', async () => {
  const imageBytes = Buffer.from([0xff, 0xd8, 0xff, 0xd9]);
  const requests = [];
  const proxy = createProxyHandler({
    lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    fetch: async (input, init) => {
      requests.push({ url: new URL(String(input)), init });
      if (requests.length === 1) {
        return new Response(null, {
          status: 302,
          headers: { location: 'https://a-static.mlcdn.com.br/1200x1200/produto.jpg?token=private' }
        });
      }
      return new Response(imageBytes, {
        status: 200,
        headers: { 'content-type': 'image/jpeg; charset=binary' }
      });
    }
  });
  const imageUrl = 'https://wx.mlcdn.com.br/800x800/produto.jpg?sig=query-secret';
  const res = createResponseRecorder();
  await proxy({
    method: 'GET',
    query: { resource: 'magalu-image', url: imageUrl }
  }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.headers['content-type'], 'image/jpeg');
  assert.deepEqual(res.payload, imageBytes);
  assert.equal(requests.length, 2);
  assert.equal(new Headers(requests[0].init.headers).get('accept'), 'image/*');
  assert.equal(new Headers(requests[0].init.headers).get('referer'), 'https://www.magazineluiza.com.br/');
});

test('Magalu image proxy rejects external redirects, non-image bodies, and upstream 403 safely', async () => {
  const resolvePublic = async () => [{ address: '93.184.216.34', family: 4 }];
  const sourceUrl = 'https://wx.mlcdn.com.br/800x800/produto.jpg?sig=query-secret';

  const blockedProxy = createProxyHandler({
    lookup: resolvePublic,
    fetch: async () => new Response(null, {
      status: 302,
      headers: { location: 'https://outside.example/image?token=private' }
    })
  });
  const blocked = createResponseRecorder();
  await blockedProxy({ method: 'GET', query: { resource: 'magalu-image', url: sourceUrl } }, blocked);
  assert.equal(blocked.statusCode, 400);
  assert.deepEqual(blocked.payload, { error: 'redirect_rejected' });

  const htmlProxy = createProxyHandler({
    lookup: resolvePublic,
    fetch: async () => new Response('<html>denied</html>', {
      status: 200,
      headers: { 'content-type': 'text/html' }
    })
  });
  const html = createResponseRecorder();
  await htmlProxy({ method: 'GET', query: { resource: 'magalu-image', url: sourceUrl } }, html);
  assert.equal(html.statusCode, 415);
  assert.deepEqual(html.payload, { error: 'unsupported_image' });

  const deniedProxy = createProxyHandler({
    lookup: resolvePublic,
    fetch: async () => new Response('private response body', {
      status: 403,
      headers: { 'content-type': 'text/html' }
    })
  });
  const denied = createResponseRecorder();
  await deniedProxy({ method: 'GET', query: { resource: 'magalu-image', url: sourceUrl } }, denied);
  assert.equal(denied.statusCode, 403);
  assert.deepEqual(denied.payload, { error: 'upstream_http_403' });
  assert.doesNotMatch(JSON.stringify([blocked.payload, html.payload, denied.payload]), /outside\.example|token=private|query-secret|private response body/);
});

test('Shopee API proxy rejects requests without the shared Proxy BR secret', async () => {
  const originalFetch = globalThis.fetch;
  let fetchCalls = 0;
  globalThis.fetch = async () => {
    fetchCalls += 1;
    return new Response('unexpected');
  };
  try {
    await withProxySecret(undefined, async () => {
      const unconfigured = createResponseRecorder();
      await handler({
        method: 'POST',
        headers: { 'x-proxy-secret': 'anything' },
        body: { resource: 'shopee-api' }
      }, unconfigured);
      assert.equal(unconfigured.statusCode, 503);
    });
    await withProxySecret('expected-secret', async () => {
      for (const headers of [{}, { 'x-proxy-secret': 'wrong-secret' }]) {
        const unauthorized = createResponseRecorder();
        await handler({
          method: 'POST',
          headers,
          body: { resource: 'shopee-api' }
        }, unauthorized);
        assert.equal(unauthorized.statusCode, 401);
        assert.deepEqual(unauthorized.payload, { error: 'unauthorized' });
      }
    });
    assert.equal(fetchCalls, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('Shopee API proxy relays only signed affiliate GraphQL operations to the fixed endpoint', async () => {
  const apiBody = JSON.stringify({
    query: 'mutation { generateShortLink(input: { originUrl: "https://shopee.com.br/product/123/456", subIds: ["tenant-sub"] }) { shortLink } }'
  });
  const authorization = `SHA256 Credential=tenant-app, Timestamp=1797150000, Signature=${'a'.repeat(64)}`;
  let upstreamRequest;
  await withProxySecret('proxy-secret', async () => {
  const proxy = createProxyHandler({
    fetch: async (input, init) => {
      upstreamRequest = { url: String(input), init };
      return Response.json({ data: { generateShortLink: { shortLink: 'https://s.shopee.com.br/short' } } });
    }
  });
  const res = createResponseRecorder();
  await proxy({
    method: 'POST',
    headers: { 'x-proxy-secret': 'proxy-secret' },
    body: {
      resource: 'shopee-api',
      url: 'https://open-api.affiliate.shopee.com.br/graphql',
      authorization,
      body: apiBody
    }
  }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(upstreamRequest.url, 'https://open-api.affiliate.shopee.com.br/graphql');
  assert.equal(upstreamRequest.init.method, 'POST');
  assert.equal(upstreamRequest.init.redirect, 'error');
  assert.equal(upstreamRequest.init.body, apiBody);
  assert.equal(new Headers(upstreamRequest.init.headers).get('authorization'), authorization);
  assert.deepEqual(JSON.parse(res.payload.body), {
    data: { generateShortLink: { shortLink: 'https://s.shopee.com.br/short' } }
  });

  const blockedProxy = createProxyHandler({ fetch: async () => {
    throw new Error('must not fetch unsupported API operations');
  } });
  const blocked = createResponseRecorder();
  await blockedProxy({
    method: 'POST',
    headers: { 'x-proxy-secret': 'proxy-secret' },
    body: {
      resource: 'shopee-api',
      url: 'https://attacker.example/graphql',
      authorization,
      body: apiBody
    }
  }, blocked);
  assert.equal(blocked.statusCode, 400);
  });
});

test('Shopee item proxy fetches exact item IDs and returns bounded JSON for tenant parsing', async () => {
  const itemUrl = 'https://shopee.com.br/api/v4/item/get?shopid=123&itemid=456';
  const proxy = createProxyHandler({
    lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    fetch: async (input, init) => {
      assert.equal(String(input), itemUrl);
      assert.equal(init.redirect, 'error');
      assert.equal(new Headers(init.headers).get('referer'), 'https://shopee.com.br/');
      return Response.json({ data: { itemid: 456, shopid: 123, name: 'Produto real' } });
    }
  });
  const res = createResponseRecorder();
  await proxy({
    method: 'GET',
    query: { resource: 'shopee-item', shopid: '123', itemid: '456' }
  }, res);
  assert.equal(res.statusCode, 200);
  assert.equal(res.payload.status, 200);
  assert.deepEqual(JSON.parse(res.payload.body), {
    data: { itemid: 456, shopid: 123, name: 'Produto real' }
  });
});

test('Shopee page proxy resolves short-page metadata destinations and returns product HTML', async () => {
  const shortUrl = 'https://s.shopee.com.br/short-code';
  const productUrl = 'https://shopee.com.br/product/123/456';
  const requests = [];
  const proxy = createProxyHandler({
    fetch: async (input) => {
      requests.push(String(input));
      if (String(input) === shortUrl) {
        return new Response(`<meta property="og:url" content="${productUrl}">`, {
          status: 200,
          headers: { 'content-type': 'text/html' }
        });
      }
      return new Response('<h1>Produto Shopee</h1>', {
        status: 200,
        headers: { 'content-type': 'text/html' }
      });
    }
  });
  const res = createResponseRecorder();
  await proxy({
    method: 'GET',
    query: { resource: 'shopee-page', url: shortUrl }
  }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.payload.finalUrl, productUrl);
  assert.match(res.payload.html, /Produto Shopee/);
  assert.deepEqual(requests, [shortUrl, productUrl]);
});

test('Shopee page proxy preserves JSON product payloads for metadata extraction', async () => {
  const productUrl = 'https://shopee.com.br/opaanlp/123/456';
  const productPayload = JSON.stringify({
    product: {
      name: 'Produto Shopee em JSON',
      price: 11990000,
      images: ['product-image-hash-1', 'product-image-hash-2']
    }
  });
  const proxy = createProxyHandler({
    fetch: async () => new Response(productPayload, {
      status: 200,
      headers: { 'content-type': 'application/json' }
    })
  });
  const res = createResponseRecorder();
  await proxy({
    method: 'GET',
    query: { resource: 'shopee-page', url: productUrl }
  }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.payload.finalUrl, productUrl);
  assert.equal(res.payload.contentType, 'application/json');
  assert.equal(res.payload.html, productPayload);
});

test('Shopee image proxy returns image bytes and rejects non-image or external redirects', async () => {
  const imageUrl = 'https://down-br.img.susercontent.com/file/product-hash';
  const imageBytes = Buffer.from([0xff, 0xd8, 0xff, 0xd9]);
  const proxy = createProxyHandler({
    lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    fetch: async (input, init) => {
      assert.equal(String(input), imageUrl);
      assert.equal(init.redirect, 'manual');
      return new Response(imageBytes, { headers: { 'content-type': 'image/jpeg' } });
    }
  });
  const res = createResponseRecorder();
  await proxy({
    method: 'GET',
    query: { resource: 'shopee-image', url: imageUrl }
  }, res);
  assert.equal(res.statusCode, 200);
  assert.equal(res.headers['content-type'], 'image/jpeg');
  assert.deepEqual(res.payload, imageBytes);

  const blockedProxy = createProxyHandler({
    lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    fetch: async () => new Response(null, {
      status: 302,
      headers: { location: 'https://outside.example/image.jpg' }
    })
  });
  const blocked = createResponseRecorder();
  await blockedProxy({
    method: 'GET',
    query: { resource: 'shopee-image', url: imageUrl }
  }, blocked);
  assert.equal(blocked.statusCode, 400);
  assert.deepEqual(blocked.payload, { error: 'redirect_rejected' });
});

import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { createHmac, timingSafeEqual } from 'node:crypto';

const ALLOWED_HOSTS = [
  'shopee.com.br',
  'shopee.com',
  's.shopee.com.br',
  'shopee.promo',
  'shopee.ee',
  'shp.ee',
  'sho.pe',
  'amazon.com.br',
  'amazon.com',
  'link.amazon',
  'amzn.to',
  'amzn.com',
  'a.co',
  'amzn.divulgador.link',
  'amzlink.to',
  'amzlink.com',
  'magazineluiza.com.br',
  'magazinevoce.com.br',
  'divulgador.magalu.com',
  'magalu.me',
  'maga.lu',
  'magazineluiza.onelink.me',
  'magalu.com.br'
];
const MAX_REDIRECTS = 5;
const MAX_HTML_BYTES = 500 * 1024;
// Amazon product pages can exceed 1 MB. Keep a bounded 5 MB read for Amazon only.
const MAX_AMAZON_HTML_BYTES = 5 * 1024 * 1024;
const MAX_AMAZON_PROXY_RESPONSE_BYTES = 6 * 1024 * 1024;
const MAX_MAGALU_HTML_BYTES = 1024 * 1024;
const MAX_MAGALU_IMAGE_BYTES = 8 * 1024 * 1024;
const MAX_SHOPEE_IMAGE_BYTES = 10 * 1024 * 1024;
const SHOPEE_AFFILIATE_API = 'https://open-api.affiliate.shopee.com.br/graphql';
const SHOPEE_IMAGE_HOSTS = new Set(['down-br.img.susercontent.com']);
const SHORT_HOSTS = new Set([
  'shopee.promo',
  's.shopee.com.br',
  'shopee.ee',
  'shope.ee',
  'shp.ee',
  'sho.pe'
]);
const AMAZON_SHORT_HOSTS = new Set([
  'amzn.to',
  'amzn.com',
  'a.co',
  'link.amazon',
  'link.amazon.com',
  'link.amazon.com.br',
  'amzlink.to',
  'amzlink.com',
  'amzn.divulgador.link'
]);
const EXACT_ALLOWED_HOSTS = new Set(['amzn.divulgador.link', 'magazineluiza.onelink.me']);
const MAGALU_SHORT_HOSTS = new Set([
  'divulgador.magalu.com',
  'magalu.me',
  'maga.lu',
  'magazineluiza.onelink.me'
]);
const MAGALU_ALLOWED_HOSTS = new Set([
  'magazineluiza.com.br',
  'www.magazineluiza.com.br',
  'magazinevoce.com.br',
  'www.magazinevoce.com.br',
  'magalu.com.br',
  'www.magalu.com.br',
  'divulgador.magalu.com',
  'magalu.me',
  'maga.lu',
  'magazineluiza.onelink.me'
]);
const MAGALU_PRODUCT_HOSTS = new Set([
  'magazineluiza.com.br',
  'www.magazineluiza.com.br',
  'magazinevoce.com.br',
  'www.magazinevoce.com.br',
  'magalu.com.br',
  'www.magalu.com.br'
]);
const MAGALU_IMAGE_HOSTS = new Set([
  ...MAGALU_PRODUCT_HOSTS,
  'a-static.mlcdn.com.br'
]);
const REQUEST_TIMEOUT_MS = 8_000;
const USER_AGENT =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1';
const MERCADO_LIVRE_PROXY_HOSTS = ['mercadolivre.com.br', 'mercadolivre.com'];
const MERCADO_LIVRE_PROXY_REQUEST_HEADERS = [
  'cookie',
  'x-csrf-token',
  'user-agent',
  'origin',
  'referer',
  'accept',
  'content-type'
];
const MERCADO_LIVRE_PROXY_RESPONSE_HEADERS = [
  'content-type',
  'location',
  'x-csrf-token',
  'csrf-token'
];
const MERCADO_LIVRE_PROXY_TIMEOUT_MS = 12_000;

function isPublicAddress(address) {
  const version = isIP(address);
  if (version === 4) {
    const [first, second, third, fourth] = address.split('.').map(Number);
    if (![first, second, third, fourth].every(Number.isInteger)) return false;
    return first !== 0 && first !== 10 && first !== 127 && first < 224 &&
      !(first === 100 && second >= 64 && second <= 127) &&
      !(first === 169 && second === 254) &&
      !(first === 172 && second >= 16 && second <= 31) &&
      !(first === 192 && (second === 0 || second === 168)) &&
      !(first === 192 && second === 88 && third === 99) &&
      !(first === 198 && (second === 18 || second === 19 || second === 51)) &&
      !(first === 203 && second === 0 && third === 113);
  }
  if (version !== 6) return false;
  const normalized = address.toLowerCase();
  return normalized !== '::' && normalized !== '::1' &&
    !normalized.startsWith('::ffff:') && !normalized.startsWith('fc') &&
    !normalized.startsWith('fd') && !/^fe[89ab]/.test(normalized) &&
    !normalized.startsWith('ff') && !normalized.startsWith('2001:db8:');
}

function isMagaluHost(hostname) {
  return MAGALU_ALLOWED_HOSTS.has(hostname.toLowerCase());
}

function isMagaluDomainHost(hostname) {
  const host = hostname.toLowerCase();
  return ['magazineluiza.com.br', 'magazinevoce.com.br', 'magalu.com.br']
    .some((domain) => host === domain || host.endsWith(`.${domain}`)) ||
    MAGALU_SHORT_HOSTS.has(host);
}

async function assertPublicMagaluUrl(url, resolveHost = dnsLookup) {
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    (url.port !== '' && url.port !== '443') ||
    !isMagaluHost(url.hostname)
  ) {
    throw new Error('Magalu URL is outside the HTTPS host allowlist');
  }
  const addresses = isIP(url.hostname)
    ? [{ address: url.hostname }]
    : await resolveHost(url.hostname, { all: true, verbatim: true });
  if (!addresses.length || addresses.some(({ address }) => !isPublicAddress(address))) {
    throw new Error('Magalu host does not resolve to public addresses');
  }
}

async function assertPublicMagaluImageUrl(value, pageUrl, resolveHost = dnsLookup) {
  let imageUrl;
  try {
    imageUrl = new URL(value, pageUrl);
  } catch {
    return null;
  }
  const hostname = imageUrl.hostname.toLowerCase();
  const allowedImageHost = MAGALU_IMAGE_HOSTS.has(hostname) ||
    hostname === 'mlcdn.com.br' || hostname.endsWith('.mlcdn.com.br');
  if (
    imageUrl.protocol !== 'https:' ||
    imageUrl.username ||
    imageUrl.password ||
    (imageUrl.port !== '' && imageUrl.port !== '443') ||
    !allowedImageHost
  ) return null;
  try {
    await assertPublicMagaluUrl(imageUrl, resolveHost);
  } catch {
    if (hostname === 'a-static.mlcdn.com.br' || hostname === 'mlcdn.com.br' ||
      hostname.endsWith('.mlcdn.com.br')) {
      const addresses = await resolveHost(hostname, { all: true, verbatim: true });
      if (!addresses.length || addresses.some(({ address }) => !isPublicAddress(address))) return null;
    } else {
      return null;
    }
  }
  return imageUrl.toString();
}

async function assertPublicShopeeUrl(url, resolveHost = dnsLookup) {
  const hostname = url.hostname.toLowerCase();
  const allowed = SHOPEE_IMAGE_HOSTS.has(hostname) ||
    ['shopee.com.br', 'shopee.com', 'susercontent.com'].some((domain) =>
      hostname === domain || hostname.endsWith(`.${domain}`)
    );
  if (
    url.protocol !== 'https:' || url.username || url.password ||
    (url.port !== '' && url.port !== '443') || !allowed
  ) throw new Error('Shopee URL is outside the HTTPS host allowlist');
  const addresses = isIP(hostname)
    ? [{ address: hostname }]
    : await resolveHost(hostname, { all: true, verbatim: true });
  if (!addresses.length || addresses.some(({ address }) => !isPublicAddress(address))) {
    throw new Error('Shopee host does not resolve to public addresses');
  }
}

async function readShopeeImage(response) {
  const contentType = response.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase();
  if (!contentType?.startsWith('image/')) throw new Error('image_content_type_rejected');
  const contentLength = Number(response.headers.get('content-length'));
  if (Number.isFinite(contentLength) && contentLength > MAX_SHOPEE_IMAGE_BYTES) {
    await response.body?.cancel();
    throw new Error('image_size_limit');
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error('image_body_missing');
  const chunks = [];
  let bytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > MAX_SHOPEE_IMAGE_BYTES) {
        await reader.cancel();
        throw new Error('image_size_limit');
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  if (bytes === 0) throw new Error('image_body_missing');
  return { bytes: Buffer.concat(chunks, bytes), contentType };
}

async function fetchShopeeImage(rawUrl, signal, fetcher, resolveHost) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error('image_url_invalid');
  }
  for (let redirect = 0; redirect <= MAX_REDIRECTS; redirect += 1) {
    try {
      await assertPublicShopeeUrl(url, resolveHost);
    } catch {
      throw new Error(redirect === 0 ? 'image_host_rejected' : 'image_redirect_rejected');
    }
    const response = await fetcher(url, {
      redirect: 'manual',
      signal,
      headers: { Accept: 'image/*', Referer: 'https://shopee.com.br/' }
    });
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      await response.body?.cancel();
      if (!location || redirect === MAX_REDIRECTS) throw new Error('image_redirect_rejected');
      try {
        url = new URL(location, url);
        await assertPublicShopeeUrl(url, resolveHost);
      } catch {
        throw new Error('image_redirect_rejected');
      }
      continue;
    }
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`image_upstream_http_${response.status}`);
    }
    return await readShopeeImage(response);
  }
  throw new Error('image_redirect_rejected');
}

async function handleShopeeApiProxy(req, res, fetcher) {
  const expectedSecret = process.env.PROXY_SECRET;
  if (!expectedSecret) {
    return res.status(503).json({ error: 'proxy authentication is not configured' });
  }
  if (!matchesProxySecret(expectedSecret, req.headers?.['x-proxy-secret'])) {
    return res.status(401).json({ error: 'unauthorized' });
  }

  const payload = parseMercadoLivreProxyBody(req.body);
  if (
    !payload || typeof payload !== 'object' || Array.isArray(payload) ||
    payload.resource !== 'shopee-api' || payload.url !== SHOPEE_AFFILIATE_API ||
    typeof payload.body !== 'string' || payload.body.length > 32_000 ||
    typeof payload.authorization !== 'string' ||
    !/^SHA256 Credential=[^,\s]+, Timestamp=\d+, Signature=[a-f\d]{64}$/i.test(payload.authorization)
  ) return res.status(400).json({ error: 'invalid Shopee API proxy request' });

  let query;
  try {
    query = JSON.parse(payload.body)?.query;
  } catch {
    query = undefined;
  }
  if (typeof query !== 'string' ||
    !/^\s*(?:mutation\s*\{\s*generateShortLink\(|query\s*\{\s*productOfferV2\()/i.test(query)) {
    return res.status(400).json({ error: 'unsupported Shopee API operation' });
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const upstream = await fetcher(SHOPEE_AFFILIATE_API, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        Authorization: payload.authorization
      },
      body: payload.body,
      redirect: 'error',
      signal: controller.signal
    });
    return res.status(200).json({
      status: upstream.status,
      contentType: upstream.headers.get('content-type'),
      body: await upstream.text()
    });
  } catch {
    return res.status(502).json({ error: 'Shopee API upstream request failed' });
  } finally {
    clearTimeout(timeout);
  }
}

async function readMagaluImage(response) {
  const contentType = response.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase();
  if (!contentType?.startsWith('image/')) throw new Error('image_content_type_rejected');
  const contentLength = Number(response.headers.get('content-length'));
  if (Number.isFinite(contentLength) && contentLength > MAX_MAGALU_IMAGE_BYTES) {
    await response.body?.cancel();
    throw new Error('image_size_limit');
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error('image_body_missing');
  const chunks = [];
  let bytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > MAX_MAGALU_IMAGE_BYTES) {
        await reader.cancel();
        throw new Error('image_size_limit');
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return { bytes: Buffer.concat(chunks, bytes), contentType };
}

async function fetchMagaluImage(rawUrl, signal, fetcher, resolveHost) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error('image_url_invalid');
  }
  for (let redirect = 0; redirect <= MAX_REDIRECTS; redirect += 1) {
    const validatedUrl = await assertPublicMagaluImageUrl(url.toString(), url, resolveHost);
    if (!validatedUrl) throw new Error('image_host_rejected');
    url = new URL(validatedUrl);
    const response = await fetcher(url, {
      redirect: 'manual',
      signal,
      headers: {
        Accept: 'image/*',
        'User-Agent': USER_AGENT,
        Referer: 'https://www.magazineluiza.com.br/'
      }
    });
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      await response.body?.cancel();
      if (!location || redirect === MAX_REDIRECTS) throw new Error('image_redirect_rejected');
      let destination;
      try {
        destination = new URL(location, url);
      } catch {
        throw new Error('image_redirect_rejected');
      }
      const validatedDestination = await assertPublicMagaluImageUrl(destination.toString(), destination, resolveHost);
      if (!validatedDestination) throw new Error('image_redirect_rejected');
      url = new URL(validatedDestination);
      continue;
    }
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`image_upstream_http_${response.status}`);
    }
    return await readMagaluImage(response);
  }
  throw new Error('image_redirect_rejected');
}

function isMercadoLivreProxyTarget(value) {
  try {
    const url = new URL(value);
    const hostname = url.hostname.toLowerCase();
    return url.protocol === 'https:' &&
      (url.port === '' || url.port === '443') &&
      !url.username &&
      !url.password &&
      MERCADO_LIVRE_PROXY_HOSTS.some((domain) =>
        hostname === domain || hostname.endsWith(`.${domain}`)
      );
  } catch {
    return false;
  }
}

function matchesProxySecret(expected, supplied) {
  if (typeof expected !== 'string' || typeof supplied !== 'string') return false;
  const expectedBuffer = Buffer.from(expected);
  const suppliedBuffer = Buffer.from(supplied);
  return expectedBuffer.length === suppliedBuffer.length &&
    timingSafeEqual(expectedBuffer, suppliedBuffer);
}

export function createShopeeDiagnosticFingerprint(shopId, itemId) {
  const secret = process.env.PROXY_SECRET?.trim();
  if (!secret) return undefined;
  const digest = createHmac('sha256', secret)
    .update(`v1:${shopId}:${itemId}`, 'utf8')
    .digest('hex')
    .slice(0, 16);
  return `hmac-sha256:v1:${digest}`;
}

export function maskShopeeDiagnosticUrl(rawUrl) {
  try {
    const url = new URL(rawUrl);
    const publicSegments = new Set(['product', 'opaanlp', 'api', 'v4', 'item', 'get', 'graphql']);
    const pathname = url.pathname.split('/').map((segment) => {
      if (!segment) return '';
      if (/^\d+$/.test(segment)) return ':id';
      return publicSegments.has(segment.toLowerCase()) ? segment.toLowerCase() : ':segment';
    }).join('/');
    return `${url.hostname.toLowerCase()}${pathname.startsWith('/') ? pathname : `/${pathname}`}`;
  } catch {
    return '[invalid-url]';
  }
}

export function sanitizeShopeeDiagnosticMessage(value) {
  if (typeof value !== 'string') return '';
  if (/captcha|challenge|verification|verify you are human|robot check/i.test(value)) return 'challenge_required';
  if (/forbidden|access denied|blocked/i.test(value)) return 'access_denied';
  if (/unauthori[sz]ed|credential|signature/i.test(value)) return 'authentication_error';
  if (/rate.?limit|too many requests/i.test(value)) return 'rate_limited';
  if (/not found|does not exist/i.test(value)) return 'not_found';
  if (/invalid|malformed|unsupported/i.test(value)) return 'invalid_request';
  const status = value.match(/\bHTTP\s*(\d{3})\b/i)?.[1];
  return status ? `http_${status}` : 'upstream_error';
}

function sanitizeShopeeDiagnosticCode(value) {
  if (typeof value !== 'string' && typeof value !== 'number') return undefined;
  const code = String(value);
  if (/forbidden|access.?denied|permission.?denied|blocked/i.test(code)) return 'ACCESS_BLOCKED';
  if (/unauthori[sz]ed|credential|signature/i.test(code)) return 'AUTH_FAILURE';
  if (/rate.?limit/i.test(code)) return 'RATE_LIMITED';
  if (/not.?found/i.test(code)) return 'NOT_FOUND';
  if (/invalid|malformed|unsupported/i.test(code)) return 'INVALID_REQUEST';
  return 'UPSTREAM_ERROR';
}

function safeShopeeDiagnosticKeys(value, limit = 16) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return [];
  return Object.keys(value).slice(0, limit).map((key) =>
    /^[A-Za-z][A-Za-z\d_]{0,40}$/.test(key) ? key : '[key]'
  );
}

function safeShopeeErrorDetails(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return [];
  const candidates = [];
  if (Array.isArray(value.errors)) candidates.push(...value.errors);
  if (value.error !== undefined) candidates.push(value.error);
  if (value.message !== undefined || value.code !== undefined) candidates.push(value);
  if (value.data && typeof value.data === 'object' && !Array.isArray(value.data)) {
    if (value.data.error !== undefined) candidates.push(value.data.error);
    if (value.data.message !== undefined || value.data.code !== undefined) candidates.push(value.data);
    if (Array.isArray(value.data.errors)) candidates.push(...value.data.errors);
  }
  return candidates.slice(0, 4).flatMap((candidate) => {
    if (typeof candidate === 'string') {
      return [{ message: sanitizeShopeeDiagnosticMessage(candidate) }];
    }
    if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) return [];
    const code = sanitizeShopeeDiagnosticCode(candidate.code ?? candidate.errorCode ?? candidate.error_code);
    const message = candidate.message ?? candidate.msg ?? candidate.error_description;
    return [{
      ...(code ? { code } : {}),
      ...(typeof message === 'string'
        ? { message: sanitizeShopeeDiagnosticMessage(message) }
        : {})
    }];
  });
}

function parseMercadoLivreProxyBody(body) {
  if (typeof body !== 'string') return body;
  try {
    return JSON.parse(body);
  } catch {
    return null;
  }
}

async function handleMercadoLivreProxy(req, res) {
  const expectedSecret = process.env.PROXY_SECRET;
  if (!expectedSecret) {
    return res.status(503).json({ error: 'proxy authentication is not configured' });
  }
  if (!matchesProxySecret(expectedSecret, req.headers?.['x-proxy-secret'])) {
    return res.status(401).json({ error: 'unauthorized' });
  }

  const payload = parseMercadoLivreProxyBody(req.body);
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return res.status(400).json({ error: 'invalid request body' });
  }

  const targetMethod = typeof payload.method === 'string'
    ? payload.method.toUpperCase()
    : '';
  if (
    !isMercadoLivreProxyTarget(payload.url) ||
    !['GET', 'POST'].includes(targetMethod) ||
    (payload.body !== undefined && typeof payload.body !== 'string') ||
    (targetMethod === 'GET' && payload.body !== undefined)
  ) {
    return res.status(400).json({ error: 'invalid Mercado Livre proxy request' });
  }

  const targetHeaders = {};
  if (payload.headers && typeof payload.headers === 'object' && !Array.isArray(payload.headers)) {
    for (const [name, value] of Object.entries(payload.headers)) {
      const normalizedName = name.toLowerCase();
      if (
        MERCADO_LIVRE_PROXY_REQUEST_HEADERS.includes(normalizedName) &&
        typeof value === 'string'
      ) {
        targetHeaders[normalizedName] = value;
      }
    }
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), MERCADO_LIVRE_PROXY_TIMEOUT_MS);
  try {
    const upstream = await fetch(payload.url, {
      method: targetMethod,
      headers: targetHeaders,
      ...(payload.body === undefined ? {} : { body: payload.body }),
      redirect: 'manual',
      signal: controller.signal
    });
    const responseHeaders = {};
    for (const name of MERCADO_LIVRE_PROXY_RESPONSE_HEADERS) {
      const value = upstream.headers.get(name);
      if (value) responseHeaders[name] = value;
    }
    const extendedHeaders = upstream.headers;
    const setCookie = typeof extendedHeaders.getSetCookie === 'function'
      ? extendedHeaders.getSetCookie()
      : (upstream.headers.get('set-cookie') ?? '')
          .split(/,(?=\s*[^;,=\s]+=[^;,]*)/)
          .filter(Boolean);

    return res.status(200).json({
      status: upstream.status,
      headers: responseHeaders,
      setCookie,
      body: await upstream.text()
    });
  } catch (error) {
    const status = error instanceof Error && error.name === 'AbortError' ? 504 : 502;
    return res.status(status).json({ error: 'Mercado Livre upstream request failed' });
  } finally {
    clearTimeout(timeout);
  }
}

function isAllowedShopeeUrl(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  const hostname = url.hostname.toLowerCase();
  return url.protocol === 'https:' &&
    ALLOWED_HOSTS.some((host) =>
      hostname === host ||
      (!EXACT_ALLOWED_HOSTS.has(host) && hostname.endsWith(`.${host}`))
    );
}

async function readHtml(response, maxBytes = MAX_HTML_BYTES, truncateAtLimit = false, options = {}) {
  const reader = response.body?.getReader();
  if (!reader) {
    options.onEmptyBody?.();
    if (options.tolerateReadFailure) return '';
    throw new Error('Shopee returned an empty response');
  }

  const chunks = [];
  let size = 0;
  try {
    while (true) {
      let chunk;
      try {
        chunk = await reader.read();
      } catch (error) {
        if (!options.tolerateReadFailure) throw error;
        options.onReadError?.(error);
        break;
      }
      const { done, value } = chunk;
      if (done) break;
      if (size + value.byteLength > maxBytes) {
        if (truncateAtLimit) {
          chunks.push(value.subarray(0, maxBytes - size));
          size = maxBytes;
          await reader.cancel();
          break;
        }
        await reader.cancel();
        throw new Error('Shopee HTML response exceeded the size limit');
      }
      size += value.byteLength;
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, size).toString('utf8');
}

function getAttribute(tag, name) {
  const escapedName = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return tag.match(new RegExp(`\\b${escapedName}\\s*=\\s*(["'])(.*?)\\1`, 'i'))?.[2];
}

function decodeCandidate(value) {
  let decoded = value
    .trim()
    .replace(/^["']|["']$/g, '')
    .replace(/&amp;/gi, '&')
    .replace(/&#x26;?/gi, '&')
    .replace(/&#38;?/g, '&')
    .replace(/\\u0026/gi, '&')
    .replace(/\\\//g, '/');
  if (/^https?%3A%2F%2F/i.test(decoded)) {
    try {
      decoded = decodeURIComponent(decoded);
    } catch {
      // Keep the candidate unchanged if it contains malformed percent-encoding.
    }
  }
  return decoded;
}

function isShopeeShortUrl(value) {
  try {
    return SHORT_HOSTS.has(new URL(value).hostname.toLowerCase());
  } catch {
    return false;
  }
}

function isShopeeProductUrl(value) {
  let url;
  try {
    url = new URL(decodeCandidate(value));
  } catch {
    return false;
  }
  if (
    url.protocol !== 'https:' ||
    !['shopee.com.br', 'www.shopee.com.br'].includes(url.hostname.toLowerCase()) ||
    isShopeeShortUrl(url.toString())
  ) return false;

  return /-i\.\d+\.\d+(?:\/|$)/i.test(url.pathname) ||
    /^\/(?:product|opaanlp)\/\d+\/\d+(?:\/|$)/i.test(url.pathname);
}

function isAmazonShortUrl(value) {
  try {
    return AMAZON_SHORT_HOSTS.has(new URL(value).hostname.toLowerCase());
  } catch {
    return false;
  }
}

function isAmazonProductUrl(value) {
  let url;
  try {
    url = new URL(decodeCandidate(value));
  } catch {
    return false;
  }
  const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  const isAmazonDomain = ['amazon.com.br', 'amazon.com'].some((domain) =>
    hostname === domain || hostname.endsWith(`.${domain}`)
  );
  if (url.protocol !== 'https:' || !isAmazonDomain || isAmazonShortUrl(url.toString())) {
    return false;
  }

  return /\/(?:dp|gp\/product|gp\/aw\/d)\/[A-Z0-9]{10}(?:\/|$)/i.test(url.pathname);
}

export function extractAmazonProductUrlFromHtml(html) {
  const candidates = [];
  for (const match of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = match[0];
    const property = getAttribute(tag, 'property')?.toLowerCase();
    const name = getAttribute(tag, 'name')?.toLowerCase();
    if (property === 'og:url' || name === 'og:url') {
      const content = getAttribute(tag, 'content');
      if (content) candidates.push(content);
    }
  }

  for (const match of html.matchAll(/<link\b[^>]*>/gi)) {
    const tag = match[0];
    const rel = getAttribute(tag, 'rel')?.toLowerCase().split(/\s+/) ?? [];
    const href = getAttribute(tag, 'href');
    if (rel.includes('canonical') && href) candidates.push(href);
  }

  for (const match of html.matchAll(/https?:[^\s"'<>]+/gi)) {
    candidates.push(match[0]);
  }

  for (const candidate of candidates) {
    const decoded = decodeCandidate(candidate);
    if (isAmazonProductUrl(decoded)) return new URL(decoded).toString();
  }
  return null;
}

function isMagaluShortUrl(value) {
  try {
    return MAGALU_SHORT_HOSTS.has(new URL(value).hostname.toLowerCase());
  } catch {
    return false;
  }
}

function isMagaluProductUrl(value) {
  let url;
  try {
    url = new URL(decodeCandidate(value));
  } catch {
    return false;
  }
  if (
    url.protocol !== 'https:' ||
    !MAGALU_PRODUCT_HOSTS.has(url.hostname.toLowerCase()) ||
    isMagaluShortUrl(url.toString())
  ) return false;

  return url.pathname.split('/').some((segment) => segment.toLowerCase() === 'p');
}

export function extractMagaluProductUrlFromHtml(html) {
  const candidates = [];
  for (const match of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = match[0];
    const property = getAttribute(tag, 'property')?.toLowerCase();
    const name = getAttribute(tag, 'name')?.toLowerCase();
    if (property === 'og:url' || name === 'og:url') {
      const content = getAttribute(tag, 'content');
      if (content) candidates.push(content);
    }
  }

  for (const match of html.matchAll(/<link\b[^>]*>/gi)) {
    const tag = match[0];
    const rel = getAttribute(tag, 'rel')?.toLowerCase().split(/\s+/) ?? [];
    const href = getAttribute(tag, 'href');
    if (rel.includes('canonical') && href) candidates.push(href);
  }

  for (const match of html.matchAll(/<a\b[^>]*>/gi)) {
    const href = getAttribute(match[0], 'href');
    if (href) candidates.push(href);
  }

  for (const match of html.matchAll(/https?:[^\s"'<>]+/gi)) {
    candidates.push(match[0]);
  }

  for (const candidate of candidates) {
    const decoded = decodeCandidate(candidate);
    if (isMagaluProductUrl(decoded)) return new URL(decoded).toString();
  }
  return null;
}

export function extractShopeeUrlFromHtml(html) {
  const candidates = [];
  const configUrl = html.match(
    /\bCONFIG\s*=\s*\{[\s\S]{0,20000}?\bhttpUrl\s*:\s*(["'])(.*?)\1/i
  )?.[2];
  if (configUrl) candidates.push(configUrl);

  for (const match of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = match[0];
    const property = getAttribute(tag, 'property')?.toLowerCase();
    const name = getAttribute(tag, 'name')?.toLowerCase();
    if (property === 'og:url' || name === 'og:url') {
      const content = getAttribute(tag, 'content');
      if (content) candidates.push(content);
    }
  }

  for (const match of html.matchAll(/<link\b[^>]*>/gi)) {
    const tag = match[0];
    const rel = getAttribute(tag, 'rel')?.toLowerCase().split(/\s+/) ?? [];
    const href = getAttribute(tag, 'href');
    if (rel.includes('canonical') && href) candidates.push(href);
  }

  for (const match of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = match[0];
    if (getAttribute(tag, 'http-equiv')?.toLowerCase() !== 'refresh') continue;
    const content = getAttribute(tag, 'content');
    const refreshUrl = content?.match(
      /\burl\s*=\s*(?:"([^"]+)"|'([^']+)'|([^;]+))/i
    );
    const candidate = refreshUrl?.[1] ?? refreshUrl?.[2] ?? refreshUrl?.[3];
    if (candidate) candidates.push(candidate);
  }

  for (const match of html.matchAll(/https?:[^\s"'<>]+/gi)) {
    candidates.push(match[0]);
  }

  for (const candidate of candidates) {
    const decoded = decodeCandidate(candidate);
    if (isShopeeProductUrl(decoded)) return new URL(decoded).toString();
  }
  return null;
}

function getOgImage(html, pageUrl) {
  for (const match of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = match[0];
    if (getAttribute(tag, 'property')?.toLowerCase() !== 'og:image') continue;
    const content = getAttribute(tag, 'content');
    if (!content) return null;
    try {
      const imageUrl = new URL(content.replace(/&amp;/gi, '&'), pageUrl);
      return imageUrl.protocol === 'https:' ? imageUrl.toString() : null;
    } catch {
      return null;
    }
  }
  return null;
}

function extractAmazonMetadata(html, pageUrl) {
  const decode = (value) => htmlText(decodeCandidate(value ?? ''));
  const title = html.match(/<span\b[^>]*\bid=["']productTitle["'][^>]*>([\s\S]*?)<\/span>/i)?.[1]
    ?? html.match(/<h1\b[^>]*>([\s\S]*?)<\/h1>/i)?.[1]
    ?? html.match(/<meta\b[^>]*(?:property|name)=["']og:title["'][^>]*content=["']([^"']+)/i)?.[1]
    ?? null;

  const whole = html.match(/<span\b[^>]*class=["'][^"']*a-price-whole[^"']*["'][^>]*>([\s\S]*?)<\/span>/i)?.[1]
    ?? null;
  const fraction = html.match(/<span\b[^>]*class=["'][^"']*a-price-fraction[^"']*["'][^>]*>([\s\S]*?)<\/span>/i)?.[1]
    ?? null;
  let price = null;
  if (whole) {
    const wholeText = htmlText(whole).replace(/\D/g, '');
    const fractionText = fraction ? htmlText(fraction).replace(/\D/g, '') : '';
    if (wholeText) {
      price = fractionText
        ? `R$ ${wholeText.replace(/(\d)(?=(\d{3})+$)/g, '$1.')},${fractionText}`
        : `R$ ${wholeText.replace(/(\d)(?=(\d{3})+$)/g, '$1.')}`;
    }
  }
  if (!price) {
    const offscreen = [...html.matchAll(/<span\b[^>]*class=["'][^"']*a-offscreen[^"']*["'][^>]*>([\s\S]*?)<\/span>/gi)]
      .map((match) => htmlText(match[1] ?? ''))
      .find((value) => /R\$\s*[\d.]+(?:,\d{1,2})?/.test(value));
    if (offscreen) price = offscreen.match(/R\$\s*[\d.]+(?:,\d{1,2})?/i)?.[0]?.replace(/\s+/g, ' ') ?? null;
  }
  if (!price) {
    const modernContainer = html.match(/<(?:span|div)\b[^>]*(?:id|class)=["'][^"']*(?:corePriceDisplay_desktop_feature_div|corePrice_feature_div|apex_desktop|apex_offerDisplay_desktop|twister-plus-inline-twister|priceToPay|apexPriceToPay|buyingPrice|priceInsideBuyBox_feature_div)[^"']*["'][^>]*>([\s\S]*?)<\/(?:span|div)>/i)?.[1] ?? '';
    const modernWhole = modernContainer.match(/class=["'][^"']*a-price-whole[^"']*["'][^>]*>([\s\S]*?)<\/span>/i)?.[1];
    const modernFraction = modernContainer.match(/class=["'][^"']*a-price-fraction[^"']*["'][^>]*>([\s\S]*?)<\/span>/i)?.[1];
    if (modernWhole) {
      const wholeText = htmlText(modernWhole).replace(/\D/g, '');
      const fractionText = modernFraction ? htmlText(modernFraction).replace(/\D/g, '') : '';
      if (wholeText) price = fractionText
        ? `R$ ${wholeText.replace(/(\d)(?=(\d{3})+$)/g, '$1.')},${fractionText}`
        : `R$ ${wholeText.replace(/(\d)(?=(\d{3})+$)/g, '$1.')}`;
    }
  }
  if (!price) {
    for (const match of html.matchAll(/<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
      try {
        const parsed = JSON.parse(htmlText(match[1] ?? '').trim());
        const visit = (value) => {
          if (Array.isArray(value)) return value.map(visit).find(Boolean);
          if (!value || typeof value !== 'object') return null;
          const record = value;
          const offers = Array.isArray(record.offers) ? record.offers : record.offers && typeof record.offers === 'object' ? [record.offers] : [];
          for (const offer of offers) {
            if (!offer || typeof offer !== 'object') continue;
            const spec = offer.priceSpecification && typeof offer.priceSpecification === 'object' ? offer.priceSpecification : null;
            const candidate = offer.price ?? offer.lowPrice ?? spec?.price ?? spec?.minPrice ?? null;
            if (candidate !== null && candidate !== undefined) {
              const raw = String(candidate).replace(/[^\d,.]/g, '').replace(/\./g, '').replace(',', '.');
              const amount = Number(raw);
              if (Number.isFinite(amount) && amount >= 0) {
                return `R$ ${new Intl.NumberFormat('pt-BR', { minimumFractionDigits: 2, maximumFractionDigits: 2 }).format(amount)}`;
              }
            }
          }
          return Object.values(record).map(visit).find(Boolean);
        };
        price = visit(parsed);
        if (price) break;
      } catch {
        continue;
      }
    }
  }

  let imageUrl = null;
  const landingMatch = html.match(/<img\b[^>]*\bid=["']landingImage["'][^>]*>/i)?.[0] ?? null;
  if (landingMatch) {
    const oldHires = getAttribute(landingMatch, 'data-old-hires');
    if (oldHires) imageUrl = oldHires;
  }
  if (!imageUrl) {
    const dynamic = landingMatch ? getAttribute(landingMatch, 'data-a-dynamic-image') : null;
    if (dynamic) {
      try {
        const map = JSON.parse(dynamic.replace(/&quot;/gi, '"'));
        if (map && typeof map === 'object' && !Array.isArray(map)) {
          imageUrl = Object.entries(map)
            .sort((left, right) => {
              const ld = Array.isArray(left[1]) ? left[1] : [];
              const rd = Array.isArray(right[1]) ? right[1] : [];
              return (Math.max(Number(rd[0]) || 0, Number(rd[1]) || 0)) -
                (Math.max(Number(ld[0]) || 0, Number(ld[1]) || 0));
            })[0]?.[0] ?? null;
        }
      } catch {
        imageUrl = null;
      }
    }
  }
  if (!imageUrl) {
    for (const match of html.matchAll(/<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
      try {
        const parsed = JSON.parse(htmlText(match[1] ?? '').trim());
        const visit = (value) => {
          if (Array.isArray(value)) return value.map(visit).find(Boolean);
          if (!value || typeof value !== 'object') return null;
          const record = value;
          const rawImage = record.image ?? record.contentUrl ?? record.thumbnailUrl ?? null;
          if (Array.isArray(rawImage)) {
            for (const candidate of rawImage) {
              const url = typeof candidate === 'string' ? candidate : candidate && typeof candidate === 'object' ? candidate.url ?? candidate.contentUrl : null;
              if (typeof url === 'string') return url;
            }
          }
          if (typeof rawImage === 'string') return rawImage;
          if (rawImage && typeof rawImage === 'object') return rawImage.url ?? rawImage.contentUrl ?? null;
          return Object.values(record).map(visit).find(Boolean);
        };
        const jsonImage = visit(parsed);
        if (jsonImage) {
          imageUrl = jsonImage;
          break;
        }
      } catch {
        continue;
      }
    }
  }
  if (!imageUrl) imageUrl = getOgImage(html, pageUrl);

  if (imageUrl) {
    try {
      const absolute = new URL(imageUrl, pageUrl);
      if (absolute.protocol === 'https:' && !absolute.username && !absolute.password) {
        imageUrl = absolute.toString();
      } else {
        imageUrl = null;
      }
    } catch {
      imageUrl = null;
    }
  }

  return {
    ...(title ? { title: decode(title) } : {}),
    ...(price ? { price } : {}),
    ...(imageUrl ? { imageUrl } : {})
  };
}

function htmlText(value) {
  return value
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;|&#160;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/\s+/g, ' ')
    .trim();
}

function magaluPrice(value) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return new Intl.NumberFormat('pt-BR', { style: 'currency', currency: 'BRL' })
      .format(value).replace(/\u00a0/g, ' ');
  }
  if (typeof value !== 'string') return null;
  const text = htmlText(value);
  const match = text.match(/^(?:R\$\s*)?((?:\d{1,3}(?:\.\d{3})+|\d+)(?:,\d{1,2})?|\d+\.\d{1,2})$/i);
  if (!match?.[1]) return null;
  const numberText = match[1];
  const normalized = numberText.includes(',')
    ? numberText.replace(/\./g, '').replace(',', '.')
    : /^\d{1,3}(?:\.\d{3})+$/.test(numberText)
      ? numberText.replace(/\./g, '')
      : numberText;
  const amount = Number(normalized);
  return Number.isFinite(amount)
    ? new Intl.NumberFormat('pt-BR', { style: 'currency', currency: 'BRL' })
      .format(amount).replace(/\u00a0/g, ' ')
    : null;
}

function magaluOfferPrice(offer) {
  if (Array.isArray(offer)) {
    for (const candidate of offer) {
      const price = magaluOfferPrice(candidate);
      if (price) return price;
    }
    return null;
  }
  if (!offer || typeof offer !== 'object') return magaluPrice(offer);
  const specifications = Array.isArray(offer.priceSpecification)
    ? offer.priceSpecification
    : [offer.priceSpecification];
  const specificationPrice = specifications
    .filter((specification) => specification && typeof specification === 'object')
    .map((specification) => magaluPrice(specification.price ?? specification.minPrice))
    .find(Boolean);
  return magaluPrice(offer.price ?? offer.lowPrice ?? offer.minPrice) ?? specificationPrice;
}

function findMagaluJsonLdProduct(value) {
  if (Array.isArray(value)) {
    for (const entry of value) {
      const product = findMagaluJsonLdProduct(entry);
      if (product) return product;
    }
    return null;
  }
  if (!value || typeof value !== 'object') return null;
  const record = value;
  const typeValue = Array.isArray(record['@type']) ? record['@type'] : [record['@type']];
  if (typeValue.some((type) => typeof type === 'string' && /(?:^|\/)Product$/i.test(type))) {
    const offers = record.offers;
    const imageValue = Array.isArray(record.image) ? record.image[0] : record.image;
    const image = typeof imageValue === 'string'
      ? imageValue
      : imageValue && typeof imageValue === 'object'
        ? imageValue.url ?? imageValue.contentUrl
        : undefined;
    const oldPriceCandidate = Array.isArray(offers)
      ? offers.map((offer) => offer && typeof offer === 'object'
        ? offer.originalPrice ?? offer.oldPrice ?? offer.listPrice ?? offer.priceSpecification?.highPrice
        : undefined)
      : offers && typeof offers === 'object'
        ? offers.originalPrice ?? offers.oldPrice ?? offers.listPrice ?? offers.priceSpecification?.highPrice
        : undefined;
    const oldPrice = magaluPrice(Array.isArray(oldPriceCandidate)
      ? oldPriceCandidate.find((candidate) => magaluPrice(candidate))
      : oldPriceCandidate) ?? magaluPrice(record.originalPrice ?? record.oldPrice);
    return {
      title: typeof record.name === 'string' ? record.name : undefined,
      price: magaluOfferPrice(offers) ?? magaluPrice(record.price),
      oldPrice,
      imageUrl: typeof image === 'string' ? image : undefined
    };
  }
  for (const child of Object.values(record)) {
    const product = findMagaluJsonLdProduct(child);
    if (product) return product;
  }
  return null;
}

function magaluMetaContent(html, names) {
  for (const match of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = match[0];
    const key = (getAttribute(tag, 'property') ?? getAttribute(tag, 'name') ??
      getAttribute(tag, 'itemprop') ?? '').toLowerCase();
    if (!names.includes(key)) continue;
    const value = getAttribute(tag, 'content');
    if (value) return htmlText(value);
  }
  return undefined;
}

function extractMagaluMetadataFromHtml(html) {
  const products = [];
  for (const match of html.matchAll(/<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
    try {
      const product = findMagaluJsonLdProduct(JSON.parse((match[1] ?? '').trim()));
      if (product) products.push(product);
    } catch {
      continue;
    }
  }
  const structured = products[0] ?? {};
  const heading = html.match(/<h1\b[^>]*>([\s\S]*?)<\/h1>/i)?.[1];
  const title = htmlText(heading ?? '') ||
    (typeof structured.title === 'string' ? htmlText(structured.title) : '') ||
    magaluMetaContent(html, ['og:title', 'twitter:title']);
  const visiblePriceMarkup = html.match(
    /<(?:span|div|p)\b[^>]*(?:class|data-testid)=["'][^"']*(?:price-template__text|price-current|price__current|current-price|price-value|price__value|price-current-value|product-price|price-template__price)[^"']*["'][^>]*>([\s\S]*?)<\/(?:span|div|p)\s*>/i
  )?.[1];
  const visibleOldPriceMarkup = html.match(
    /<(?:s|del|span|div|p)\b[^>]*(?:class|data-testid)=["'][^"']*(?:price-template__from|price-original|price-old|previous-price|old-price)[^"']*["'][^>]*>([\s\S]*?)<\/(?:s|del|span|div|p)\s*>/i
  )?.[1];
  const visibleOldPrice = visibleOldPriceMarkup ? magaluPrice(visibleOldPriceMarkup) : null;
  const visiblePrice = visiblePriceMarkup ? magaluPrice(visiblePriceMarkup) : null;
  const price = visiblePrice ??
    magaluPrice(magaluMetaContent(html, ['product:price:amount', 'og:price:amount']) ?? '') ??
    structured.price ?? null;
  const image = magaluMetaContent(html, [
    'og:image:secure_url', 'og:image', 'twitter:image', 'product:image'
  ]) ?? structured.imageUrl ??
    html.match(/<(?:img|source)\b[^>]*(?:src|data-src|data-original)=["']([^"']+)["'][^>]*>/i)?.[1];
  const oldPrice = visibleOldPrice ?? structured.oldPrice ?? null;
  return {
    title: title && title.length <= 500 ? title : null,
    price: typeof price === 'string' && price.length <= 100 ? price : null,
    oldPrice: typeof oldPrice === 'string' && oldPrice.length <= 100 ? oldPrice : null,
    imageUrl: typeof image === 'string' && image.length <= 2_048 ? image : null
  };
}

async function validateMagaluMetadataImage(metadata, pageUrl, resolveHost) {
  if (!metadata.imageUrl) return { ...metadata, imageUrl: null };
  try {
    const imageUrl = await assertPublicMagaluImageUrl(metadata.imageUrl, pageUrl, resolveHost);
    return { ...metadata, imageUrl };
  } catch {
    return { ...metadata, imageUrl: null };
  }
}

async function fetchShopeePage(initialUrl, signal, fetcher, resolveHost, magaluRequest) {
  let url = new URL(initialUrl);
  for (let redirects = 0; redirects <= MAX_REDIRECTS; redirects += 1) {
    if (magaluRequest) {
      await assertPublicMagaluUrl(url, resolveHost);
    } else if (!isAllowedShopeeUrl(url.toString())) {
      throw new Error('URL or redirect is outside the Shopee domain allowlist');
    }
    const response = await fetcher(url, {
      redirect: 'manual',
      signal,
      headers: {
        'User-Agent': USER_AGENT,
        'Accept-Language': 'pt-BR,pt;q=0.9',
        Accept: 'text/html'
      }
    });
    if (response.status < 300 || response.status >= 400) {
      return { response, url };
    }
    const location = response.headers.get('location');
    await response.body?.cancel();
    if (!location) throw new Error('Shopee redirect did not include a destination');
    if (redirects === MAX_REDIRECTS) throw new Error('Too many Shopee redirects');
    url = new URL(location, url);
  }
  throw new Error('Could not resolve Shopee page');
}

function amazonAsinFromUrl(value) {
  try {
    return new URL(value).pathname.match(/\/(?:dp|gp\/product|gp\/aw\/d)\/([A-Z0-9]{10})(?:\/|$)/i)?.[1]?.toUpperCase();
  } catch {
    return undefined;
  }
}

function amazonFallbackUrls(rawUrl) {
  const asin = amazonAsinFromUrl(rawUrl);
  if (!asin) return [];
  const original = new URL(rawUrl);
  const domain = original.hostname.toLowerCase().endsWith('amazon.com.br')
    ? 'amazon.com.br'
    : 'amazon.com';
  return [
    `https://www.${domain}/gp/product/${asin}`,
    `https://www.${domain}/s?k=${encodeURIComponent(asin)}`
  ].filter((candidate, index, candidates) =>
    candidate !== original.toString() && candidates.indexOf(candidate) === index
  );
}

function amazonBlockedHtml(html) {
  return /captcha|robot check|unusual traffic|automated access|access denied|sorry, we just need to make sure/i
    .test(html.replace(/<[^>]*>/g, ' '));
}

function amazonReadFailure(response, html, readFailure) {
  if (readFailure) return readFailure;
  if (!html.trim()) {
    return { error: 'Amazon upstream response body is empty', code: 'AMAZON_EMPTY_BODY', stage: 'readHtml' };
  }
  if (response.status >= 400) {
    return {
      error: 'Amazon upstream returned an HTTP error',
      code: `AMAZON_UPSTREAM_HTTP_${response.status}`,
      stage: 'fetchShopeePage'
    };
  }
  if (amazonBlockedHtml(html)) {
    return { error: 'Amazon upstream returned a blocked page', code: 'AMAZON_BLOCKED_RESPONSE', stage: 'readHtml' };
  }
  if (Buffer.byteLength(html) < 2_048) {
    return { error: 'Amazon upstream response was too short', code: 'AMAZON_SHORT_RESPONSE', stage: 'readHtml' };
  }
  return undefined;
}

async function fetchAmazonPageWithFallback(rawUrl, signal, fetcher, resolveHost) {
  const attemptedUrls = new Set([rawUrl]);
  const readPage = async (candidateUrl) => {
    try {
      const page = await fetchShopeePage(candidateUrl, signal, fetcher, resolveHost, false);
      let readFailure;
      const html = await readHtml(page.response, MAX_AMAZON_HTML_BYTES, true, {
        tolerateReadFailure: true,
        onReadError: () => {
          readFailure = {
            error: 'Amazon response stream failed while reading',
            code: 'AMAZON_FETCH_EXCEPTION',
            stage: 'readHtml'
          };
        },
        onEmptyBody: () => {
          readFailure = {
            error: 'Amazon upstream response body is empty',
            code: 'AMAZON_EMPTY_BODY',
            stage: 'readHtml'
          };
        }
      });
      return {
        response: page.response,
        url: page.url,
        html,
        failure: amazonReadFailure(page.response, html, readFailure)
      };
    } catch (error) {
      const redirectLimit = error instanceof Error && error.message === 'Too many Shopee redirects';
      const emptyBody = error instanceof Error && error.message === 'Shopee returned an empty response';
      return {
        response: undefined,
        url: new URL(candidateUrl),
        html: '',
        failure: {
          error: redirectLimit
            ? 'Amazon redirect limit exceeded'
            : emptyBody
              ? 'Amazon upstream response body is empty'
              : 'Amazon upstream request failed',
          code: redirectLimit
            ? 'AMAZON_REDIRECT_LIMIT'
            : emptyBody
              ? 'AMAZON_EMPTY_BODY'
              : 'AMAZON_FETCH_EXCEPTION',
          stage: emptyBody ? 'readHtml' : 'fetchShopeePage'
        }
      };
    }
  };

  let bestPage = await readPage(rawUrl);
  if (!bestPage.failure) return bestPage;

  for (const fallbackUrl of amazonFallbackUrls(rawUrl)) {
    if (attemptedUrls.has(fallbackUrl)) continue;
    attemptedUrls.add(fallbackUrl);
    const fallbackPage = await readPage(fallbackUrl);
    if (fallbackUrl.includes('/s?')) {
      let recoveredProduct = false;
      const productUrl = extractAmazonProductUrlFromHtml(fallbackPage.html);
      if (productUrl && !attemptedUrls.has(productUrl)) {
        attemptedUrls.add(productUrl);
        const productPage = await readPage(productUrl);
        if (!productPage.failure) return productPage;
        bestPage = productPage;
        recoveredProduct = true;
      }
      if (!recoveredProduct && fallbackPage.failure && fallbackPage.html.length > bestPage.html.length) {
        bestPage = fallbackPage;
      }
      continue;
    }
    if (!fallbackPage.failure) return fallbackPage;
    if (fallbackPage.html.length > bestPage.html.length) bestPage = fallbackPage;
  }
  return bestPage;
}

export const config = { regions: ['gru1'] };

export function createProxyHandler(dependencies = {}) {
  const fetcher = dependencies.fetch ?? ((input, init) => globalThis.fetch(input, init));
  const resolveHost = dependencies.lookup ?? dnsLookup;

  return async function handler(req, res) {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Proxy-Secret');

    if (req.method === 'OPTIONS') return res.status(204).end();
    if (req.method === 'POST') {
      const payload = parseMercadoLivreProxyBody(req.body);
      if (payload?.resource === 'shopee-api') return handleShopeeApiProxy(req, res, fetcher);
      return handleMercadoLivreProxy(req, res);
    }
    if (req.method !== 'GET') {
      res.setHeader('Allow', 'GET, POST, OPTIONS');
      return res.status(405).json({ error: 'method not allowed' });
    }

    if (req.query?.resource === 'magalu-image') {
      const imageUrl = typeof req.query?.url === 'string' ? req.query.url : '';
      if (!imageUrl) return res.status(400).json({ error: 'missing image url' });
      try {
        const image = await fetchMagaluImage(
          imageUrl,
          AbortSignal.timeout(8_000),
          fetcher,
          resolveHost
        );
        res.setHeader('Content-Type', image.contentType);
        res.setHeader('Cache-Control', 'no-store');
        return res.status(200).send(image.bytes);
      } catch (error) {
        const message = error instanceof Error ? error.message : '';
        const upstreamStatus = message.match(/^image_upstream_http_(\d{3})$/)?.[1];
        const status = error instanceof Error && error.name === 'TimeoutError'
          ? 504
          : upstreamStatus
            ? Number(upstreamStatus)
            : message === 'image_size_limit'
              ? 413
              : message === 'image_content_type_rejected'
                ? 415
                : message === 'image_url_invalid' || message === 'image_host_rejected' ||
                    message === 'image_redirect_rejected'
                  ? 400
                  : 502;
        const reason = error instanceof Error && error.name === 'TimeoutError'
          ? 'timeout'
          : message === 'image_size_limit'
            ? 'size_limit'
            : message === 'image_content_type_rejected'
              ? 'unsupported_image'
              : message === 'image_redirect_rejected'
                ? 'redirect_rejected'
                : message === 'image_host_rejected' || message === 'image_url_invalid'
                  ? 'host_rejected'
                  : upstreamStatus
                    ? `upstream_http_${upstreamStatus}`
                    : 'image_proxy_failed';
        return res.status(status).json({ error: reason });
      }
    }

    if (req.query?.resource === 'shopee-image') {
      const imageUrl = typeof req.query?.url === 'string' ? req.query.url : '';
      if (!imageUrl) return res.status(400).json({ error: 'missing image url' });
      try {
        const image = await fetchShopeeImage(
          imageUrl,
          AbortSignal.timeout(8_000),
          fetcher,
          resolveHost
        );
        res.setHeader('Content-Type', image.contentType);
        res.setHeader('Cache-Control', 'no-store');
        return res.status(200).send(image.bytes);
      } catch (error) {
        const message = error instanceof Error ? error.message : '';
        const upstreamStatus = message.match(/^image_upstream_http_(\d{3})$/)?.[1];
        const status = error instanceof Error && error.name === 'TimeoutError'
          ? 504
          : upstreamStatus
            ? Number(upstreamStatus)
            : message === 'image_size_limit'
              ? 413
              : message === 'image_content_type_rejected'
                ? 415
                : message === 'image_url_invalid' || message === 'image_host_rejected' ||
                    message === 'image_redirect_rejected'
                  ? 400
                  : 502;
        const reason = error instanceof Error && error.name === 'TimeoutError'
          ? 'timeout'
          : message === 'image_size_limit'
            ? 'size_limit'
            : message === 'image_content_type_rejected'
              ? 'unsupported_image'
              : message === 'image_redirect_rejected'
                ? 'redirect_rejected'
                : message === 'image_host_rejected' || message === 'image_url_invalid'
                  ? 'host_rejected'
                  : upstreamStatus
                    ? `upstream_http_${upstreamStatus}`
                    : 'image_proxy_failed';
        return res.status(status).json({ error: reason });
      }
    }

    if (req.query?.resource === 'shopee-item') {
      const shopId = typeof req.query?.shopid === 'string' ? req.query.shopid : '';
      const itemId = typeof req.query?.itemid === 'string' ? req.query.itemid : '';
      if (!/^\d{1,20}$/.test(shopId) || !/^\d{1,20}$/.test(itemId)) {
        return res.status(400).json({ error: 'invalid Shopee item identifiers' });
      }
      const itemUrl = new URL('https://shopee.com.br/api/v4/item/get');
      itemUrl.searchParams.set('shopid', shopId);
      itemUrl.searchParams.set('itemid', itemId);
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
      try {
        await assertPublicShopeeUrl(itemUrl, resolveHost);
        const upstream = await fetcher(itemUrl, {
          redirect: 'error',
          signal: controller.signal,
          headers: {
            Accept: 'application/json',
            Referer: 'https://shopee.com.br/',
            'User-Agent': USER_AGENT
          }
        });
        const upstreamContentType = upstream.headers.get('content-type');
        const upstreamBody = await readHtml(upstream, 128 * 1024);
        let upstreamPayload;
        try {
          upstreamPayload = JSON.parse(upstreamBody);
        } catch {
          upstreamPayload = undefined;
        }
        const upstreamErrors = safeShopeeErrorDetails(upstreamPayload);
        if (!upstream.ok || upstreamErrors.length > 0) {
          console.warn('[proxy-br] Shopee exact-item upstream response', {
            stage: 'exactItem',
            upstreamStatus: upstream.status,
            contentType: upstreamContentType?.split(';', 1)[0]?.trim().toLowerCase() ?? null,
            upstreamUrl: maskShopeeDiagnosticUrl(itemUrl.toString()),
            ...(createShopeeDiagnosticFingerprint(shopId, itemId)
              ? { idFingerprint: createShopeeDiagnosticFingerprint(shopId, itemId) }
              : {}),
            bodyType: upstreamPayload === undefined ? 'non_json' : 'json',
            responseKeys: safeShopeeDiagnosticKeys(upstreamPayload),
            errors: upstreamErrors,
            ...(!upstream.ok && upstreamErrors.length === 0
              ? { blockReason: 'upstream_http_error_without_structured_message' }
              : {})
          });
        }
        return res.status(200).json({
          status: upstream.status,
          contentType: upstreamContentType,
          body: upstreamBody
        });
      } catch (error) {
        const status = error instanceof Error && error.name === 'AbortError' ? 504 : 502;
        return res.status(status).json({ error: 'Shopee item upstream request failed' });
      } finally {
        clearTimeout(timeout);
      }
    }

    const rawUrl = typeof req.query?.url === 'string' ? req.query.url : '';
    if (!rawUrl) return res.status(400).json({ error: 'missing url' });
    let inputUrl;
    try {
      inputUrl = new URL(rawUrl);
    } catch {
      return res.status(400).json({ error: 'invalid url' });
    }
    const magaluRequest = isMagaluDomainHost(inputUrl.hostname);
    if (!isAllowedShopeeUrl(rawUrl) ||
      (magaluRequest && !MAGALU_ALLOWED_HOSTS.has(inputUrl.hostname.toLowerCase()))) {
      return res.status(400).json({ error: 'unsupported Magalu host' });
    }
    const amazonRequest = isAmazonShortUrl(rawUrl) || isAmazonProductUrl(rawUrl);

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    let amazonStage = 'proxy_handler';
    try {
      let response;
      let url;
      let html;
      let amazonFailure;
      if (amazonRequest) {
        const amazonPage = await fetchAmazonPageWithFallback(
          rawUrl, controller.signal, fetcher, resolveHost
        );
        response = amazonPage.response;
        url = amazonPage.url;
        html = amazonPage.html;
        amazonFailure = amazonPage.failure;
        amazonStage = amazonFailure?.stage ?? 'fetchShopeePage';
        if (!response) {
          return res.status(502).json({
            error: amazonFailure?.error ?? 'Amazon upstream request failed',
            code: amazonFailure?.code ?? 'AMAZON_FETCH_EXCEPTION',
            stage: amazonFailure?.stage ?? 'fetchShopeePage'
          });
        }
      } else {
        amazonStage = 'fetchShopeePage';
        const page = await fetchShopeePage(
          rawUrl, controller.signal, fetcher, resolveHost, magaluRequest
        );
        response = page.response;
        url = page.url;
        amazonStage = 'readHtml';
        html = magaluRequest
          ? await readHtml(response, MAX_MAGALU_HTML_BYTES, true)
          : await readHtml(response);
      }
      const amazonShortRequest = isAmazonShortUrl(rawUrl);
      const magaluShortRequest = isMagaluShortUrl(rawUrl);
      if (req.query?.resource === 'shopee-page') {
        const isShopeeHost = (hostname) => {
          const host = hostname.toLowerCase();
          return host === 'shopee.promo' || host === 'shopee.ee' ||
            host === 'shp.ee' || host === 'sho.pe' ||
            host === 'shopee.com.br' || host.endsWith('.shopee.com.br') ||
            host === 'shopee.com' || host.endsWith('.shopee.com');
        };
        if (!isShopeeHost(url.hostname) || magaluRequest) {
          return res.status(400).json({ error: 'unsupported Shopee page host' });
        }
        let pageResponse = response;
        let pageUrl = url;
        let pageHtml = html;
        if (isShopeeShortUrl(pageUrl.toString())) {
          const extractedUrl = extractShopeeUrlFromHtml(pageHtml);
          if (extractedUrl && extractedUrl !== pageUrl.toString()) {
            const productPage = await fetchShopeePage(
              extractedUrl, controller.signal, fetcher, resolveHost, false
            );
            pageResponse = productPage.response;
            pageUrl = productPage.url;
            pageHtml = await readHtml(pageResponse);
          }
        }
        const contentType = pageResponse.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase() ?? null;
        return res.status(200).json({
          status: pageResponse.status,
          finalUrl: pageUrl.toString(),
          contentType,
          html: contentType?.includes('html') || contentType?.includes('json') ? pageHtml : ''
        });
      }
      amazonStage = 'proxy_response_parse';
      const extractedUrl = isShopeeShortUrl(url.toString())
        ? extractShopeeUrlFromHtml(html)
        : isAmazonShortUrl(url.toString())
          ? extractAmazonProductUrlFromHtml(html)
          : isMagaluShortUrl(url.toString())
            ? extractMagaluProductUrlFromHtml(html)
            : null;
      const finalAmazonUrl = amazonShortRequest
        ? extractedUrl ?? (isAmazonProductUrl(url.toString()) ? url.toString() : null)
        : undefined;
      if (amazonShortRequest && !finalAmazonUrl) {
        return res.status(422).json({
          error: 'could not extract a final Amazon product URL',
          code: 'AMAZON_SHORT_LINK_UNRESOLVED',
          stage: 'proxy_response_parse'
        });
      }
      const magaluProductRequest = magaluRequest && isMagaluProductUrl(url.toString());
      const upstreamContentType = response.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase() ?? null;
      const rawMetadata = magaluProductRequest && upstreamContentType?.includes('html')
        ? extractMagaluMetadataFromHtml(html)
        : null;
      const metadata = rawMetadata
        ? await validateMagaluMetadataImage(rawMetadata, url, resolveHost)
        : null;
      const amazonMetadata = amazonRequest
        ? extractAmazonMetadata(html, url)
        : null;
      return res.status(200).json({
        serverRegion: process.env.VERCEL_REGION ?? 'gru1',
        shopeeHTTP: response.status,
        ...(amazonFailure ?? {}),
        ...(amazonRequest ? { amazonHtml: html, amazonMetadata } : {}),
        ...(!magaluProductRequest ? {
          debug_url: amazonShortRequest ? finalAmazonUrl : extractedUrl ?? url.toString()
        } : {}),
        ...(!magaluProductRequest ? { debug_html_snippet: html.substring(0, 300) } : {}),
        imageUrl: magaluProductRequest
          ? metadata?.imageUrl ?? null
          : getOgImage(html, url),
        ...(magaluProductRequest ? {
          upstreamStatus: response.status,
          contentType: upstreamContentType,
          bytes: Buffer.byteLength(html),
          metadata
        } : {})
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'request failed';
      const status = error instanceof Error && error.name === 'AbortError' ? 504 : 502;
      if (amazonRequest) {
        const code = amazonStage === 'fetchShopeePage' && message === 'Too many Shopee redirects'
          ? 'AMAZON_REDIRECT_LIMIT'
          : amazonStage === 'readHtml' && message === 'Shopee returned an empty response'
            ? 'AMAZON_EMPTY_BODY'
            : 'AMAZON_FETCH_EXCEPTION';
        const safeMessage = code === 'AMAZON_REDIRECT_LIMIT'
          ? 'Amazon redirect limit exceeded'
          : code === 'AMAZON_EMPTY_BODY'
            ? 'Amazon upstream response body is empty'
            : 'Amazon upstream request failed';
        return res.status(status).json({
          error: safeMessage,
          code,
          stage: amazonStage
        });
      }
      return res.status(status).json({ error: message });
    } finally {
      clearTimeout(timeout);
    }
  };
}

const handler = createProxyHandler();

export default handler;

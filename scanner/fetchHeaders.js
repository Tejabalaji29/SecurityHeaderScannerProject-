const axios = require('axios');

const REQUEST_TIMEOUT_MS = 10000;
const MAX_REDIRECTS = 5;

async function fetchHeaders(targetUrl) {
  const response = await axios.get(targetUrl, {
    maxRedirects: MAX_REDIRECTS,
    timeout: REQUEST_TIMEOUT_MS,
    validateStatus: (status) => status >= 200 && status < 400,
    headers: {
      'User-Agent': 'SecurityHeaderScanner/1.0'
    }
  });

  const finalUrl = response.request?.res?.responseUrl || targetUrl;
  const normalizedFinalUrl = new URL(finalUrl).toString();

  return {
    headers: response.headers,
    status: response.status,
    finalUrl: normalizedFinalUrl,
    redirected: normalizedFinalUrl !== new URL(targetUrl).toString(),
    usesHttps: normalizedFinalUrl.startsWith('https:')
  };
}

module.exports = {
  fetchHeaders
};

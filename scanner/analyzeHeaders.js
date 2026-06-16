const SECURITY_HEADERS = [
  {
    key: 'content-security-policy',
    displayName: 'Content-Security-Policy',
    recommendation: 'Add Content-Security-Policy header to reduce cross-site scripting and data injection risk.'
  },
  {
    key: 'strict-transport-security',
    displayName: 'Strict-Transport-Security',
    recommendation: 'Add Strict-Transport-Security header to enforce HTTPS for future requests.'
  },
  {
    key: 'x-frame-options',
    displayName: 'X-Frame-Options',
    recommendation: 'Add X-Frame-Options header to reduce clickjacking risk.'
  },
  {
    key: 'x-content-type-options',
    displayName: 'X-Content-Type-Options',
    recommendation: 'Add X-Content-Type-Options header with nosniff to prevent MIME type sniffing.'
  },
  {
    key: 'referrer-policy',
    displayName: 'Referrer-Policy',
    recommendation: 'Add Referrer-Policy header to control how much referrer information is shared.'
  },
  {
    key: 'permissions-policy',
    displayName: 'Permissions-Policy',
    recommendation: 'Add Permissions-Policy header to limit access to browser features such as camera, microphone, and geolocation.'
  }
];

function analyzeHeaders(headers) {
  const normalizedHeaders = normalizeHeaderNames(headers);

  return Object.fromEntries(
    SECURITY_HEADERS.map((header) => {
      const value = normalizedHeaders[header.key];

      return [
        header.key,
        {
          displayName: header.displayName,
          present: Boolean(value),
          value: value || null,
          recommendation: value ? null : header.recommendation
        }
      ];
    })
  );
}

function normalizeHeaderNames(headers) {
  return Object.entries(headers || {}).reduce((normalized, [name, value]) => {
    normalized[name.toLowerCase()] = Array.isArray(value) ? value.join(', ') : String(value);
    return normalized;
  }, {});
}

module.exports = {
  SECURITY_HEADERS,
  analyzeHeaders
};

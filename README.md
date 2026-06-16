# Security Header Scanner

Security Header Scanner is a small Node.js project that checks a website for common HTTP security headers, prints a command-line report, and saves a JSON report to `reports/report.json`.

It does not use authentication, accounts, databases, or external storage.

## Features

- Accepts a website URL from the command line.
- Validates that the target is a valid `http://` or `https://` URL.
- Sends an HTTP/HTTPS request with Axios.
- Follows redirects automatically.
- Detects whether the final URL uses HTTPS.
- Checks common browser security headers.
- Calculates a score out of 100.
- Writes a reusable JSON report with the native `fs` module.
- Includes an optional Express web interface.
- Handles invalid URLs, timeouts, connection refusals, DNS failures, and unavailable websites.

## Requirements

- Node.js 18 or newer
- npm

## Installation

```bash
npm install
```

## CLI Usage

```bash
node index.js https://example.com
```

You can also use the npm script:

```bash
npm run scan -- https://example.com
```

Example output:

```text
===================================
Security Header Scan Report
===================================

Target: https://example.com/
Final URL: https://example.com/
HTTPS: Yes
Redirected: No
HTTP Status: 200

✓ Content-Security-Policy
✓ Strict-Transport-Security
✗ X-Frame-Options
✓ X-Content-Type-Options
✗ Referrer-Policy
✗ Permissions-Policy

Security Score: 50/100

Recommendations:
- Add X-Frame-Options header to reduce clickjacking risk.
- Add Referrer-Policy header to control how much referrer information is shared.
- Add Permissions-Policy header to limit access to browser features such as camera, microphone, and geolocation.

JSON report saved to: reports/report.json
```

## Optional Web Interface

Start the Express server:

```bash
npm start
```

Then open:

```text
http://localhost:3000
```

To use a different port:

```bash
PORT=4000 npm start
```

On Windows PowerShell:

```powershell
$env:PORT=4000; npm start
```

## JSON Report

Every successful scan creates or overwrites:

```text
reports/report.json
```

Example:

```json
{
  "target": "https://example.com/",
  "finalUrl": "https://example.com/",
  "https": true,
  "redirected": false,
  "status": 200,
  "score": 67,
  "headers": {
    "content-security-policy": true,
    "strict-transport-security": true,
    "x-frame-options": true,
    "x-content-type-options": true,
    "referrer-policy": false,
    "permissions-policy": false
  },
  "details": {
    "content-security-policy": {
      "displayName": "Content-Security-Policy",
      "present": true,
      "value": "default-src 'self'",
      "recommendation": null
    }
  },
  "recommendations": [
    "Add Referrer-Policy header to control how much referrer information is shared.",
    "Add Permissions-Policy header to limit access to browser features such as camera, microphone, and geolocation."
  ]
}
```

## Security Headers Checked

### Content-Security-Policy

Content Security Policy, usually sent as `Content-Security-Policy`, helps control which scripts, styles, images, frames, and other resources the browser is allowed to load. A strong CSP can reduce the impact of cross-site scripting and content injection vulnerabilities.

### Strict-Transport-Security

HTTP Strict Transport Security, sent as `Strict-Transport-Security`, tells browsers to use HTTPS for future visits to the same host. This helps protect users from protocol downgrade attacks and accidental insecure HTTP access.

### X-Frame-Options

`X-Frame-Options` controls whether the page can be embedded in a frame or iframe. It helps reduce clickjacking risk by preventing attackers from invisibly framing a page and tricking users into clicking sensitive controls.

### X-Content-Type-Options

`X-Content-Type-Options: nosniff` tells browsers not to guess a response's MIME type. This reduces the chance that a browser treats a file as executable script when the server intended it to be something else.

### Referrer-Policy

`Referrer-Policy` controls how much referrer information the browser sends when users navigate away from a page or load subresources. It can prevent sensitive URLs and path details from leaking to third parties.

### Permissions-Policy

`Permissions-Policy` restricts access to powerful browser features such as camera, microphone, geolocation, fullscreen, payment, and USB. It limits the browser capabilities available to the page and embedded third-party content.

## Project Structure

```text
security-header-scanner/
├── package.json
├── index.js
├── scanner/
│   ├── fetchHeaders.js
│   ├── analyzeHeaders.js
│   └── scoreCalculator.js
├── reports/
└── README.md
```

## Error Handling

The scanner maps common network and input failures to clear messages:

- Invalid URL: the input is missing, malformed, or uses an unsupported protocol.
- Timeout: the request exceeded the configured timeout.
- Connection refused: the target host rejected the connection.
- DNS resolution failure: the domain could not be resolved.
- Website unavailable: the target could not be reached or returned an unsupported response.

## Notes

This tool checks whether headers are present. It does not fully audit the strength of every header value. For example, a site may send a `Content-Security-Policy` header that is present but overly permissive. Treat this scanner as a fast first pass, not a complete web application security assessment.

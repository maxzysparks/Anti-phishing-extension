/**
 * Enhanced URL and content feature extractor for phishing detection.
 * Extracts a richer set of numerical features for the TensorFlow.js model.
 */

export function extractURLFeatures(url, context = '') {
  const features = new Array(32).fill(0);
  try {
    const u = new URL(url);
    const domain = u.hostname.toLowerCase();
    const path = u.pathname.toLowerCase();
    const full = url.toLowerCase();

    // Length features
    features[0] = Math.min(url.length / 100, 5);
    features[1] = Math.min(domain.length / 50, 3);
    features[2] = (url.match(/\./g) || []).length / 5;
    features[3] = (url.match(/-/g) || []).length / 3;
    features[4] = (url.match(/_/g) || []).length / 2;

    // Suspicious patterns
    features[5] = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(domain) ? 1 : 0; // IP
    features[6] = domain.includes('xn--') ? 1 : 0; // Punycode
    features[7] = /login|signin|account|verify|secure|update|confirm|password/.test(full) ? 1 : 0;
    features[8] = /paypal|amazon|microsoft|apple|google|bank|facebook|instagram/.test(full) ? 1 : 0;
    features[9] = (path.includes('login') || path.includes('signin') || path.includes('account')) ? 1 : 0;

    // TLD risk
    const riskyTLDs = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club', '.work', '.online'];
    features[10] = riskyTLDs.some(t => domain.endsWith(t)) ? 1 : 0;

    // Subdomain count
    features[11] = Math.min((domain.split('.').length - 2) / 3, 2);

    // HTTPS
    features[12] = u.protocol === 'https:' ? 0 : 1;

    // Query string length
    features[13] = Math.min((u.search || '').length / 50, 3);

    // Context keywords (from email body)
    const ctx = (context || '').toLowerCase();
    features[14] = /urgent|immediately|verify|suspend|locked|expired|click here|confirm/.test(ctx) ? 1 : 0;
    features[15] = /prize|winner|lottery|free|gift|bitcoin|crypto/.test(ctx) ? 1 : 0;
    features[16] = /password|ssn|credit card|bank account/.test(ctx) ? 1 : 0;

    // Domain age proxy (simple: many hyphens or numbers = younger/suspicious)
    features[17] = (domain.match(/\d/g) || []).length / 5;
    features[18] = domain.split('.').some(p => p.length > 15) ? 1 : 0;

    // Homograph-ish
    features[19] = /[^\x00-\x7F]/.test(domain) ? 1 : 0;

    // Path depth
    features[20] = Math.min(path.split('/').filter(Boolean).length / 4, 2);

    // Has @
    features[21] = url.includes('@') ? 1 : 0;

    // Shortener indicators
    features[22] = /bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly|is\.gd/.test(domain) ? 1 : 0;

    // Brand mismatch (brand in path but not domain)
    const brands = ['paypal', 'amazon', 'microsoft', 'apple', 'google'];
    const brandInPath = brands.some(b => path.includes(b));
    const brandInDomain = brands.some(b => domain.includes(b));
    features[23] = (brandInPath && !brandInDomain) ? 1 : 0;

    // Remaining features can be filled by caller or left 0
  } catch (e) {
    // invalid URL → high suspicion
    features[0] = 5;
    features[5] = 1;
  }
  return features;
}

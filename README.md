# Anti-Phishing Guardian

A browser extension that helps detect phishing links in **Gmail** and **Outlook** web apps. It uses PhishTank lookups, URL/content heuristics, and a simple TensorFlow.js model that learns from your feedback.

> **Important**: Many advanced features described in earlier versions of this README (quantum-resistant cryptography, real P2P/IPFS network, Graph Neural Networks, robust behavioral biometrics, etc.) are currently **stubs or simulations** and do not deliver production-grade implementations of those technologies. The core value today is the email link scanner + PhishTank + heuristics + basic on-device learning.

## What It Actually Does

- Scans links inside Gmail and Outlook emails
- Checks URLs against the PhishTank database (with offline caching)
- Applies heuristic rules (suspicious TLDs, IP addresses, keywords, SSL checks, etc.)
- Runs a lightweight TensorFlow.js neural network that starts randomly initialized and improves only after you provide feedback (whitelist / blacklist / report)
- Shows visual indicators (green/yellow/red) and tooltips on links
- Lets you whitelist or blacklist domains
- Stores settings, cache, and feedback locally (`chrome.storage`)

## What It Does *Not* Do (Yet)

- Real post-quantum cryptography (current `quantum-resistant-crypto.js` is a classical hash-based simulation)
- Real peer-to-peer / IPFS / WebRTC threat sharing (current P2P code stores data in `chrome.storage.local`)
- Actual Graph Neural Networks (the file uses a regular dense network + heuristics)
- Robust continuous behavioral biometrics authentication
- Pre-trained high-accuracy phishing models (the TF.js model must be trained by you via feedback)
- Broad protection outside Gmail/Outlook

## Tech Stack (Actual)

- JavaScript (ES6+)
- Webpack 5 + Babel
- TensorFlow.js (for the simple feedback-trained model)
- Supabase (optional remote threat database — see Privacy section)
- Chrome Extension Manifest V3
- Jest for limited tests

## Installation

```bash
git clone https://github.com/maxzysparks/Anti-phishing-extension.git
cd Anti-phishing-extension
npm install
npm run build          # production build → dist/
# or
npm run dev            # development watch mode
```

Then load the `dist/` folder as an unpacked extension in Chrome / Edge / Brave (`chrome://extensions` → Developer mode → Load unpacked).

## Privacy

- Most analysis happens locally in the browser.
- The extension can connect to a Supabase backend to share/report phishing URLs and sync community threat data. User-reported URLs and feedback are sent if you use the report features.
- No personal account data is collected by default.
- Hardcoded Supabase URL + anon key exist in the source (see `src/config/supabase.js`). Review and replace them if you self-host.
- Telemetry modules exist but can be treated as optional.

## Known Limitations

- Content script is sensitive to Gmail/Outlook UI changes.
- Early detections rely mostly on heuristics until the model receives feedback.
- Advanced modules under `src/ml/`, `src/security/`, and `src/network/` contain incomplete or simulated logic.
- Limited automated tests.

## Contributing

Issues and PRs are welcome. Highest-value improvements:

1. Replace stub modules with real (or remove them and clean references)
2. Improve the core phishing heuristics and PhishTank integration
3. Add proper tests
4. Make Supabase optional / configurable without hardcoding keys
5. Reduce false positives and improve content-script robustness

## License

MIT

## Author

Maxwell Onyeka ([@maxzysparks](https://github.com/maxzysparks))

// ======================================
// LinkShield AI - URL checks and model
// ======================================
// Order: clear rules first, then trusted sites, then the trained model.
// Keep hostname normalisation identical to ml/train_model.py.

window.LinkShieldModel = (function () {
    let model = null;

    const KEYWORDS = ["login", "verify", "account", "secure", "update",
        "password", "bank", "signin", "confirm"];
    const IP = /^(\d{1,3}\.){3}\d{1,3}$|^\[.*\]$/;

    async function loadModel() {
        try {
            const response = await fetch("ml/model.json", { cache: "no-cache" });
            if (!response.ok) throw new Error("Could not load model.json");
            model = await response.json();
            return true;
        } catch (error) {
            console.error("Model Loading Error:", error);
            return false;
        }
    }

    // Accept "google.com" as well as "https://google.com".
    function parseURL(input) {
        const text = input.trim();
        const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : "https://" + text);
        if (!["http:", "https:"].includes(url.protocol) || !url.hostname.includes(".") && !url.hostname.startsWith("[")) {
            throw new Error("Invalid URL");
        }
        return url;
    }

    function normalizeHost(url) {
        let host = url.hostname.replace(/\.$/, "");
        if (host.startsWith("www.") && host.split(".").length > 2) host = host.slice(4);
        return host;
    }

    // Values shown in the "URL Analysis" window.
    function extractFeatures(input) {
        const url = parseURL(input);
        const full = url.href;
        const host = url.hostname;
        return [
            full.length,
            host.length,
            (full.match(/\./g) || []).length,
            (full.match(/-/g) || []).length,
            Number(url.protocol === "https:"),
            Number(IP.test(host)),
            KEYWORDS.filter(k => full.toLowerCase().includes(k)).length,
            Math.max(0, normalizeHost(url).split(".").length - 2)
        ];
    }

    const within = (host, domain) => host === domain || host.endsWith("." + domain);

    function isTrusted(host) {
        if (model.trustedExact.includes(host)) return true;
        if (model.userContent.some(d => within(host, d))) return false;
        return model.trusted.some(d => within(host, d));
    }

    // "paypa1.com" or "paypal-account-confirm.net" on a site that is not trusted.
    function imitatedBrand(host) {
        if (model.trusted.some(d => within(host, d))) return null;
        const hasKeyword = KEYWORDS.some(k => host.includes(k));
        for (const word of host.split(/[.-]/)) {
            const plain = word.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e")
                .replace(/5/g, "s").replace(/rn/g, "m").replace(/vv/g, "w");
            if (model.brands.includes(plain) && (plain !== word || hasKeyword)) return plain;
        }
        return null;
    }

    function modelScore(host) {
        const text = "^" + host + "$";
        const grams = new Set();
        for (let n = model.ngram[0]; n <= model.ngram[1]; n++) {
            for (let i = 0; i + n <= text.length; i++) grams.add(text.slice(i, i + n));
        }
        const known = [...grams].filter(g => Object.hasOwn(model.weights, g));
        const sum = known.reduce((total, g) => total + model.weights[g], 0);
        const z = model.intercept + (known.length ? sum / Math.sqrt(known.length) : 0);
        return 1 / (1 + Math.exp(-z));
    }

    function predict(input) {
        if (!model) throw new Error("AI Model is not loaded");

        const url = parseURL(input);
        const host = normalizeHost(url);
        const brand = imitatedBrand(host);
        // A link that forwards to another address is judged by neither list.
        const redirects = [...url.searchParams.values()].some(v => /^https?:\/\//i.test(v.trim()));

        let phishing, source, reason;
        if (url.username || url.password) {
            [phishing, source, reason] = [1, "rule", "The address hides the real site behind an \"@\" sign."];
        } else if (IP.test(host)) {
            [phishing, source, reason] = [1, "rule", "The address is a raw IP number instead of a site name."];
        } else if (brand) {
            [phishing, source, reason] = [1, "rule", "The site name imitates \"" + brand + "\"."];
        } else if (isTrusted(host) && !redirects) {
            [phishing, source, reason] = [0, "trusted", "This site is on the trusted list."];
        } else {
            phishing = modelScore(host);
            source = "model";
            reason = "The model judged the site name" + (redirects ? ". Note: this link forwards to another address." : ".");
        }

        const isPhishing = phishing >= 0.5;
        return {
            url: url.href,
            prediction: isPhishing ? "Phishing" : "Legitimate",
            risk: !isPhishing ? "Low Risk" : phishing >= 0.85 ? "High Risk" : "Medium Risk",
            confidence: Math.max(phishing, 1 - phishing) * 100,
            phishingProbability: phishing * 100,
            legitimateProbability: (1 - phishing) * 100,
            source,
            reason: reason + (url.protocol === "http:" ? " The connection is not encrypted (http)." : ""),
            features: extractFeatures(input)
        };
    }

    return { loadModel, parseURL, extractFeatures, predict };
})();

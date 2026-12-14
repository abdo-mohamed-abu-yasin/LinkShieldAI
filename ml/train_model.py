"""Train the LinkShield URL model and export it to ml/model.json.

The model looks at the hostname only. In the dataset every legitimate URL is
"https://www.<site>" with no path, so scheme, "www." and path cannot be used:
a model that sees them learns the formatting instead of phishing.
"""
import json
import math
import random
from urllib.parse import urlsplit

import pandas as pd
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import normalize

DATASET_PATH = "ml/dataset.csv"
MODEL_PATH = "ml/model.json"
NGRAM = (2, 4)
VOCABULARY = 30000
# A site is called phishing only above this raw score (fewer false alarms).
THRESHOLD = 0.6

# Well-known sites (and this project's own site). Subdomains are trusted too.
TRUSTED = """google.com google.com.eg youtube.com facebook.com instagram.com whatsapp.com
twitter.com x.com linkedin.com microsoft.com live.com office.com outlook.com apple.com
icloud.com amazon.com amazon.eg netflix.com paypal.com github.com gitlab.com
stackoverflow.com wikipedia.org mozilla.org python.org claude.ai anthropic.com
openai.com chatgpt.com reddit.com telegram.org zoom.us dropbox.com adobe.com
spotify.com tiktok.com yahoo.com bing.com cloudflare.com supabase.com kaggle.com
noon.com vodafone.com.eg te.eg cib.com.eg nbe.com.eg""".split()
TRUSTED_EXACT = ["linkshieldai-1hv.pages.dev"]
# Subdomains of trusted sites where anyone can publish content.
USER_CONTENT = ["sites.google.com", "docs.google.com", "drive.google.com",
                "forms.office.com", "sway.office.com"]
BRANDS = """google facebook instagram whatsapp microsoft outlook apple icloud amazon
netflix paypal linkedin telegram yahoo dropbox adobe vodafone""".split()

SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac"}
SHARED_HOSTS = {"pages.dev", "workers.dev", "web.app", "firebaseapp.com", "github.io",
                "netlify.app", "vercel.app", "weebly.com", "weeblysite.com",
                "blogspot.com", "repl.co", "glitch.me", "wixsite.com", "000webhostapp.com"}
SUBDOMAINS = ["en", "docs", "mail", "accounts", "support", "blog", "shop", "m", "help",
              "news", "app", "developer"]


def hostname(url):
    """Same normalisation as js/model.js: lowercase, punycode, no leading www."""
    try:
        host = (urlsplit(url).hostname or "").rstrip(".")
        host = host.encode("idna").decode()
    except (ValueError, UnicodeError):
        return ""
    if host.startswith("www.") and host.count(".") > 1:
        host = host[4:]
    return host


def site(host):
    """Approximate registrable domain, used to keep one site in one split."""
    parts = host.split(".")
    if len(parts) < 3:
        return host
    two = ".".join(parts[-2:])
    long_suffix = (parts[-2] in SECOND_LEVEL and len(parts[-1]) == 2) or two in SHARED_HOSTS
    return ".".join(parts[-(3 if long_suffix else 2):])


def is_trusted(host):
    return any(host == d or host.endswith("." + d) for d in TRUSTED)


def augment(hosts, labels):
    """Add legitimate sites on common subdomains, which the dataset lacks."""
    rng = random.Random(42)
    hosts, labels = list(hosts), list(labels)
    for host, label in list(zip(hosts, labels)):
        if label == 1 and rng.random() < 0.12:
            hosts.append(rng.choice(SUBDOMAINS) + "." + host)
            labels.append(1)
    return hosts, labels


def fit(hosts, labels):
    hosts, labels = augment(hosts, labels)
    vectorizer = CountVectorizer(analyzer="char", ngram_range=NGRAM, binary=True,
                                 max_features=VOCABULARY,
                                 preprocessor=lambda h: "^" + h + "$")
    matrix = normalize(vectorizer.fit_transform(hosts))
    model = LogisticRegression(C=3, max_iter=2000, class_weight="balanced")
    model.fit(matrix, labels)
    return vectorizer, model


def main():
    df = pd.read_csv(DATASET_PATH, usecols=["URL", "label"]).dropna()
    df["host"] = [hostname(u) for u in df["URL"].astype(str)]
    # Phishing rows on trusted hosts are redirect links; the path is the problem.
    df = df[(df.host != "") & ~((df.label == 0) & df.host.map(is_trusted))]
    hosts, labels = df.host.values, df.label.astype(int).values

    folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    train, test = next(folds.split(hosts, labels, [site(h) for h in hosts]))
    vectorizer, model = fit(hosts[train], labels[train])
    scores = model.predict_proba(normalize(vectorizer.transform(hosts[test])))[:, 0]
    predicted = (scores < THRESHOLD).astype(int)  # 0 = phishing, 1 = legitimate
    cm = confusion_matrix(labels[test], predicted)
    print("Held-out sites:", len(test))
    print("Accuracy: %.2f%%" % (100 * (predicted == labels[test]).mean()))
    print("Legitimate flagged: %.2f%%" % (100 * cm[1, 0] / cm[1].sum()))
    print("Phishing missed: %.2f%%" % (100 * cm[0, 1] / cm[0].sum()))

    vectorizer, model = fit(hosts, labels)
    # sklearn scores class 1 (legitimate). Flip it to a phishing score and move
    # the threshold to 0.5 so the shown probabilities agree with the verdict.
    intercept = -float(model.intercept_[0]) - math.log(THRESHOLD / (1 - THRESHOLD))
    weights = {gram: round(-float(model.coef_[0][i]), 4)
               for gram, i in vectorizer.vocabulary_.items()}
    with open(MODEL_PATH, "w") as file:
        json.dump({"ngram": NGRAM, "intercept": intercept, "weights": weights,
                   "trusted": TRUSTED, "trustedExact": TRUSTED_EXACT,
                   "userContent": USER_CONTENT, "brands": BRANDS},
                  file, separators=(",", ":"))
    print("Saved to", MODEL_PATH)


if __name__ == "__main__":
    main()

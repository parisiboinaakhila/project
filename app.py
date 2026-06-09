from flask import Flask, request, render_template
import joblib
import pandas as pd
import requests
from bs4 import BeautifulSoup
import re
from urllib.parse import urlparse

app = Flask(__name__)

# Load the URL model
model = joblib.load("model/phishing_model.pkl")
EXPECTED_FEATURES = model.feature_names_in_

def is_url(text):
    text = text.strip()
    return ("." in text and not " " in text) or text.startswith("http")

def check_suspicious_url_structure(url):
    """Aggressively analyzes the raw URL string for classic fake/scam patterns."""
    flags = []
    
    fetch_url = url if url.startswith("http") else "http://" + url
    parsed = urlparse(fetch_url)
    domain = parsed.netloc.lower()

    # 1. IP Address Check
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", domain.split(':')[0]):
        flags.append("Uses an IP address instead of a real domain name.")

    # 2. High-Risk TLD Check
    bad_tlds = [".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".cc", ".club", ".online", ".site"]
    if any(domain.endswith(tld) for tld in bad_tlds):
        flags.append("Uses a high-risk domain extension heavily associated with spam.")

    # 3. Subdomain Stuffing
    if domain.count('.') >= 3 and "www" not in domain:
        flags.append("Has an unusually high number of subdomains.")

    # 4. URL Shorteners
    shorteners = ["bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "cutt.ly"]
    if any(s in domain for s in shorteners):
        flags.append("Uses a URL shortener to hide the true destination.")

    # ==========================================
    # NEW: 5. Deceptive Phishing Keywords in Domain
    # ==========================================
    phishing_keywords = ["login", "security", "verify", "update", "account", "secure", "support", "auth", "recover", "alert", "service"]
    if any(keyword in domain for keyword in phishing_keywords):
        flags.append("Contains deceptive security or account keywords directly in the domain name.")

    # ==========================================
    # NEW: 6. Multiple Hyphens (Common Spoofing Tactic)
    # ==========================================
    if domain.count('-') >= 2:
        flags.append("Contains multiple hyphens, a very common tactic to spoof legitimate brands.")

    # ==========================================
    # NEW: 7. Brand Typosquatting
    # ==========================================
    brands = ["paypal", "paypa1", "apple", "microsoft", "google", "amazon", "netflix", "chase", "wellsfargo"]
    for brand in brands:
        # If the brand name is in the domain, but it isn't exactly the real brand's website
        if brand in domain and domain not in [f"{brand}.com", f"www.{brand}.com"]:
            flags.append(f"Suspicious brand spoofing detected (Looks like it is targeting '{brand}').")
            break

    return flags

def check_password_strength(password):
    score = 0
    feedback = []
    if len(password) >= 8: score += 1
    else: feedback.append("It is too short (needs at least 8 characters).")
    if re.search(r"[A-Z]", password): score += 1
    else: feedback.append("It lacks uppercase letters.")
    if re.search(r"[0-9]", password): score += 1
    else: feedback.append("It lacks numbers.")
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password): score += 1
    else: feedback.append("It lacks special characters.")
    
    if score >= 3: return "✅ SAFE: Strong Password", "This password has good length and complexity."
    else: return "🚨 WARNING: Weak Password", " ".join(feedback)

def analyze_message_text(text):
    text_lower = text.lower()
    flags = []
    if any(w in text_lower for w in ["urgent", "immediate action", "suspended", "blocked", "warning", "closing"]):
        flags.append("It creates a false sense of urgency or fear.")
    if any(w in text_lower for w in ["bank", "wire", "transfer", "credit card", "payment", "invoice"]):
        flags.append("It asks for financial actions or information.")
    if any(w in text_lower for w in ["won", "lottery", "prize", "claim", "selected", "gift card", "exclusive"]):
        flags.append("It uses common scam or fake prize keywords.")
    if "http" in text_lower or "www." in text_lower:
        flags.append("It contains embedded links (do not click them unless you verify the sender!).")
        
    if len(flags) > 0: return "🚨 WARNING: Likely Scam/Phishing Message", "Why? " + " ".join(flags)
    else: return "✅ SAFE: No obvious threats detected", "This message doesn't contain common scam keywords. However, always verify the sender."

def scan_url_features(url):
    findings = {"password_found": 0, "bank_found": 0, "credit_card_found": 0, "personal_info_found": 0, "is_suspicious_domain": 0}
    url_lower = url.lower()

    if any(w in url_lower for w in ["login", "signin", "password", "auth"]): findings["password_found"] = 1
    if any(w in url_lower for w in ["bank", "secure", "account", "verify"]): findings["bank_found"] = 1
    if any(w in url_lower for w in ["pay", "billing", "card"]): findings["credit_card_found"] = 1
    
    domain = url_lower.split('//')[-1].split('/')[0]
    if domain.count('-') > 0: findings["is_suspicious_domain"] = 1

    try:
        fetch_url = url if url.startswith("http") else "http://" + url
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
        response = requests.get(fetch_url, headers=headers, timeout=3)
        soup = BeautifulSoup(response.text, 'html.parser')
        page_text = soup.get_text().lower()

        if soup.find_all('input', type='password') or "password" in page_text: findings["password_found"] = 1
        if any(w in page_text for w in ["routing number", "account number", "swift code"]): findings["bank_found"] = 1
        if any(w in page_text for w in ["credit card", "cvv", "mastercard", "visa"]): findings["credit_card_found"] = 1
        if any(w in page_text for w in ["social security", "ssn", "passport", "dob"]): findings["personal_info_found"] = 1
    except Exception:
        pass

    return findings

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/predict', methods=['POST'])
def predict():
    try:
        user_input = request.form.get('raw_input', '').strip()
        
        if not user_input:
            return render_template('index.html', prediction_text="❌ ERROR: Please enter some text to scan.")

        if is_url(user_input):
            # 1. Check for Fake URL Structure FIRST
            structural_flags = check_suspicious_url_structure(user_input)
            live_findings = scan_url_features(user_input)
            
            # If the domain is blatantly fake, override the AI immediately!
            if len(structural_flags) > 0:
                result_text = f"🚨 WARNING: '{user_input}' is a Fake or Suspicious URL!"
                reason_text = "Why? " + " ".join(structural_flags)
                return render_template('index.html', prediction_text=result_text, reason_text=reason_text, live_findings=live_findings)

            # 2. If it passed the strict URL test, run the AI model
            feature_data = {feature: 0 for feature in EXPECTED_FEATURES}
            for col in EXPECTED_FEATURES:
                col_lower = col.lower()
                if 'bank' in col_lower: feature_data[col] = live_findings["bank_found"]
                elif 'card' in col_lower or 'credit' in col_lower: feature_data[col] = live_findings["credit_card_found"]
                elif 'password' in col_lower or 'login' in col_lower: feature_data[col] = live_findings["password_found"]
                elif 'personal' in col_lower or 'info' in col_lower: feature_data[col] = live_findings["personal_info_found"]
                elif col == 'DomainLength' or col_lower == 'url_length': feature_data[col] = len(user_input)
                elif 'https' in col_lower: feature_data[col] = 1 if user_input.startswith("https") else 0
                elif 'prefix' in col_lower or 'suffix' in col_lower: feature_data[col] = live_findings["is_suspicious_domain"]

            input_df = pd.DataFrame([feature_data], columns=EXPECTED_FEATURES)
            prediction = model.predict(input_df)
            
            if prediction[0] == 1:
                result_text = f"🚨 WARNING: '{user_input}' is likely a Phishing URL!"
                reason_text = "Why? The AI model detected suspicious structures or sensitive data requests on this webpage."
            else:
                result_text = f"✅ SAFE: '{user_input}' looks like a Legitimate URL."
                reason_text = "Why? The AI found no obvious phishing indicators on this domain."
                
            return render_template('index.html', prediction_text=result_text, reason_text=reason_text, live_findings=live_findings)

        elif len(user_input) < 30 and " " not in user_input:
            result_text, reason_text = check_password_strength(user_input)
            return render_template('index.html', prediction_text=result_text, reason_text=reason_text)

        else:
            result_text, reason_text = analyze_message_text(user_input)
            return render_template('index.html', prediction_text=result_text, reason_text=reason_text)
            
    except Exception as e:
        return f"An error occurred: {e}"

if __name__ == "__main__":
    app.run(debug=True)
from flask import Flask, render_template, request, jsonify
import math
import re

app = Flask(__name__)

# Some very common weak passwords (you can expand this list)
COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "111111",
    "123123", "abc123", "password1", "iloveyou", "admin"
}


def calculate_entropy(password: str) -> float:
    """Approximate entropy based on character set size and length."""
    if not password:
        return 0.0

    charset_size = 0
    if re.search(r"[a-z]", password):
        charset_size += 26
    if re.search(r"[A-Z]", password):
        charset_size += 26
    if re.search(r"[0-9]", password):
        charset_size += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        # Rough estimate for special characters
        charset_size += 32

    if charset_size == 0:
        return 0.0

    # Entropy formula: length * log2(charset_size)
    entropy = len(password) * math.log2(charset_size)
    return round(entropy, 2)


def format_time_from_seconds(seconds: float) -> str:
    """Convert seconds into a human readable string."""
    if seconds <= 0:
        return "instantly"

    minute = 60
    hour = 60 * minute
    day = 24 * hour
    month = 30 * day
    year = 365 * day

    if seconds < 1:
        return "less than a second"
    if seconds < minute:
        return f"{seconds:.0f} seconds"
    if seconds < hour:
        return f"{seconds / minute:.1f} minutes"
    if seconds < day:
        return f"{seconds / hour:.1f} hours"
    if seconds < month:
        return f"{seconds / day:.1f} days"
    if seconds < year:
        return f"{seconds / month:.1f} months"

    years = seconds / year
    if years < 1_000:
        return f"{years:.1f} years"
    if years < 1_000_000:
        return f"{years:,.0f} years"

    return "longer than the age of the universe"


def estimate_crack_time(entropy_bits: float, guesses_per_second: float = 1e10) -> tuple[float, str]:
    """
    Estimate time to crack using brute-force.
    guesses_per_second ~1e10  (very fast offline GPU attack).
    Returns (seconds, human_readable_text).
    """
    if entropy_bits <= 0:
        return 0.0, "instantly"

    # On average, attacker needs half the keyspace
    try:
        expected_guesses = 0.5 * (2 ** entropy_bits)
    except OverflowError:
        # Entropy is huge
        return float("inf"), "longer than the age of the universe"

    seconds = expected_guesses / guesses_per_second
    return seconds, format_time_from_seconds(seconds)


def analyze_password(password: str) -> dict:
    score = 0
    feedback = []

    length = len(password)

    # 1) Handle empty
    if length == 0:
        feedback.append("Password is empty.")
        return {
            "score": 0,
            "rating": "Very Weak",
            "feedback": feedback,
            "entropy": 0.0,
            "crack_time": "instantly",
        }

    # 2) Length scoring
    if length < 8:
        feedback.append("Password is too short (less than 8 characters).")
        # score += 0
    elif 8 <= length <= 10:
        feedback.append("Length is okay (8–10 characters).")
        score += 2
    elif 11 <= length <= 14:
        feedback.append("Good length (11–14 characters).")
        score += 3
    else:
        feedback.append("Excellent length (15+ characters).")
        score += 4

    # 3) Character variety
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"[0-9]", password))
    has_special = bool(re.search(r"[^a-zA-Z0-9]", password))

    variety_count = sum([has_lower, has_upper, has_digit, has_special])

    if has_lower:
        feedback.append("Contains lowercase letters.")
    else:
        feedback.append("Add lowercase letters for better security.")

    if has_upper:
        feedback.append("Contains uppercase letters.")
    else:
        feedback.append("Add uppercase letters for better security.")

    if has_digit:
        feedback.append("Contains digits.")
    else:
        feedback.append("Add digits for better security.")

    if has_special:
        feedback.append("Contains special characters.")
    else:
        feedback.append("Add special characters (e.g. !, @, #) for better security.")

    score += variety_count * 2  # each type adds 2 points

    # 4) Penalties for patterns
    if password.isdigit():
        feedback.append("Password is only numbers – easy to guess.")
        score -= 2

    if len(set(password)) == 1:
        feedback.append("Password uses the same character repeatedly.")
        score -= 3

    if password.lower() in COMMON_PASSWORDS:
        feedback.append("Password is too common and easily guessable.")
        score -= 4

    # 5) Entropy & crack time
    entropy = calculate_entropy(password)
    crack_seconds, crack_text = estimate_crack_time(entropy)

    if entropy < 28:
        feedback.append("Entropy is low – very weak password.")
        # score += 0
    elif 28 <= entropy < 36:
        feedback.append("Entropy is moderate – could be stronger.")
        score += 1
    elif 36 <= entropy < 60:
        feedback.append("Entropy is decent – reasonably strong.")
        score += 2
    else:
        feedback.append("Entropy is high – strong password.")
        score += 3

    # Normalize score
    if score < 0:
        score = 0
    if score > 10:
        score = 10

    # Final rating
    if score <= 2:
        rating = "Very Weak"
    elif score <= 4:
        rating = "Weak"
    elif score <= 6:
        rating = "Medium"
    elif score <= 8:
        rating = "Strong"
    else:
        rating = "Very Strong"

    return {
        "score": score,
        "rating": rating,
        "feedback": feedback,
        "entropy": entropy,
        "crack_time": crack_text,
        "crack_time_seconds": crack_seconds,
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/check", methods=["POST"])
def check_password():
    data = request.get_json()
    password = data.get("password", "")
    result = analyze_password(password)
    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=True)

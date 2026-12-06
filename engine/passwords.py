from dataclasses import dataclass

COMMON_PASSWORDS = {
    "123456",
    "12345678",
    "admin",
    "letmein",
    "password",
    "password1",
    "qwerty",
}
SEQUENTIAL_FRAGMENTS = ("1234", "abcd", "qwerty")


@dataclass(frozen=True)
class PasswordAssessment:
    score: int
    rating: str
    recommendations: list[str]


def assess_password(password: str) -> PasswordAssessment:
    normalized = password.casefold()
    character_classes = sum(
        (
            any(character.islower() for character in password),
            any(character.isupper() for character in password),
            any(character.isdigit() for character in password),
            any(not character.isalnum() for character in password),
        )
    )
    score = min(len(password), 20) * 2 + character_classes * 7
    if len(password) >= 12:
        score += 12
    if len(password) >= 16:
        score += 12
    if len(password) < 8:
        score -= 20
    if normalized in COMMON_PASSWORDS:
        score -= 60
    if any(fragment in normalized for fragment in SEQUENTIAL_FRAGMENTS):
        score -= 15
    if len(set(password)) <= 2:
        score -= 20
    score = max(0, min(score, 100))

    if score < 40:
        rating = "weak"
    elif score < 65:
        rating = "fair"
    elif score < 80:
        rating = "strong"
    else:
        rating = "very strong"

    recommendations: list[str] = []
    if len(password) < 12:
        recommendations.append("Use at least 12 characters.")
    if character_classes < 3:
        recommendations.append("Use a mix of character types.")
    if normalized in COMMON_PASSWORDS or len(set(password)) <= 2:
        recommendations.append("Avoid common or highly repetitive passwords.")
    if any(fragment in normalized for fragment in SEQUENTIAL_FRAGMENTS):
        recommendations.append("Avoid predictable sequences.")
    if not recommendations:
        recommendations.append("Use a unique password for each account.")

    return PasswordAssessment(score, rating, recommendations)

import re
import math

COMMON_PASSWORDS = {
    'password', '123456', '123456789', 'qwerty', 'abc123',
    'iloveyou', 'admin', 'welcome'
}

SEQ_PATTERNS = [
    'abcdefghijklmnopqrstuvwxyz',
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    '0123456789'
]

def entropy_estimate(pw: str) -> float:
    charset = 0
    if re.search(r'[a-z]', pw): charset += 26
    if re.search(r'[A-Z]', pw): charset += 26
    if re.search(r'\d', pw): charset += 10
    if re.search(r'[^A-Za-z0-9]', pw): charset += 32
    if charset == 0:
        return 0.0
    return len(pw) * math.log2(charset)

def has_sequential(pw: str, seq_len=4) -> bool:
    for seq in SEQ_PATTERNS:
        for i in range(len(seq) - seq_len + 1):
            part = seq[i:i+seq_len]
            if part in pw or part[::-1] in pw:
                return True
    return False

def score_password(pw: str):
    score = 0
    feedback = []

    if not pw:
        return 0, ['Password is empty']

    length = len(pw)
    if length >= 12:
        score += 30
    elif length >= 8:
        score += 15
    else:
        score += 5
        feedback.append('Make it longer: use at least 8 characters (12+ is better)')

    lower = bool(re.search(r'[a-z]', pw))
    upper = bool(re.search(r'[A-Z]', pw))
    digit = bool(re.search(r'\d', pw))
    symbol = bool(re.search(r'[^A-Za-z0-9]', pw))
    variety = sum([lower, upper, digit, symbol])
    score += variety * 15

    if variety < 3:
        feedback.append('Use a mix of uppercase, lowercase, digits, and symbols')

    if pw.lower() in COMMON_PASSWORDS:
        score = min(score, 10)
        feedback.append('This is a very common password — avoid it')

    if re.search(r'(.)\1{3,}', pw):
        score -= 10
        feedback.append('Avoid repeated characters (e.g., "aaaa")')

    if has_sequential(pw, seq_len=4):
        score -= 10
        feedback.append('Avoid sequential characters (e.g., "abcd", "1234")')

    ent = entropy_estimate(pw)
    if ent >= 60:
        score += 10
    elif ent >= 40:
        score += 5
    else:
        feedback.append(f'Estimated entropy is low ({ent:.1f} bits) — increase length/variety')

    score = max(0, min(100, score))
    if not feedback:
        feedback.append('Good password — still prefer 12+ characters for high security')

    return score, feedback

def rating_from_score(score: int) -> str:
    if score >= 80:
        return 'Very Strong'
    if score >= 60:
        return 'Strong'
    if score >= 40:
        return 'Moderate'
    if score >= 20:
        return 'Weak'
    return 'Very Weak'

if __name__ == '__main__':
    try:
        while True:
            pw = input('Enter password to check (or blank to exit): ').strip()
            if not pw:
                print('Goodbye!')
                break
            score, feedback = score_password(pw)
            print(f"\nScore: {score}/100 — {rating_from_score(score)}")
            print('Feedback:')
            for f in feedback:
                print(' -', f)
            print('-' * 40)
    except (KeyboardInterrupt, EOFError):
        print('\nExiting...')

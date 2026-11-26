// timing_lab.ino — deliberately vulnerable password checker (Arduino Mega / ATmega2560)
//
// Protocol: host sends a guess terminated by '\n'.
//           board replies with exactly one byte '1' (correct) or '0' (wrong), then '\n'.
//           The reply is always the same size so only *time* leaks information.
//
// Set CONSTANT_TIME to 1 to switch to the fixed checker and watch the attack fail.

#define CONSTANT_TIME 0

const char     SECRET[]      = "k3y9";            // lowercase + digits, matches CHARSET in attack.py
const size_t   SECRET_LEN    = sizeof(SECRET) - 1;
const uint16_t STEP_DELAY_MS = 10;                // start big; shrink later (5, 2, 1...) to find the limit
const size_t   MAX_INPUT     = 32;

// ---------- VULNERABLE: early-exit comparison ----------
// Every matching character costs STEP_DELAY_MS, and we bail on the first mismatch.
// So response time ≈ (number of correct leading chars) * STEP_DELAY_MS.
bool check(const char *guess, size_t len) {
  if (len != SECRET_LEN) return false;            // length leak too — attacker pads to avoid it
  for (size_t i = 0; i < SECRET_LEN; i++) {
    if (guess[i] != SECRET[i]) return false;      // <-- the leak
    delay(STEP_DELAY_MS);                         // exaggerated "work per char"
  }
  return true;
}

// ---------- FIXED: constant-time comparison ----------
// Always walks every position, does the same work per position,
// and folds differences into one accumulator instead of branching on them.
bool check_ct(const char *guess, size_t len) {
  uint8_t diff = (len != SECRET_LEN);
  for (size_t i = 0; i < SECRET_LEN; i++) {
    uint8_t g = (i < len) ? (uint8_t)guess[i] : 0;
    diff |= g ^ (uint8_t)SECRET[i];
    delay(STEP_DELAY_MS);                         // same cost whether it matched or not
  }
  return diff == 0;
}

void setup() {
  Serial.begin(115200);
  while (!Serial) { }                             // harmless on the Mega
}

void loop() {
  static char   buf[MAX_INPUT + 1];
  static size_t n = 0;

  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\r') continue;                      // tolerate CRLF from serial monitors

    if (c == '\n') {
      buf[n] = '\0';
#if CONSTANT_TIME
      bool ok = check_ct(buf, n);
#else
      bool ok = check(buf, n);
#endif
      Serial.write(ok ? '1' : '0');
      Serial.write('\n');
      Serial.flush();                             // push the reply out now, not later
      n = 0;
    } else if (n < MAX_INPUT) {
      buf[n++] = c;
    }
  }
}
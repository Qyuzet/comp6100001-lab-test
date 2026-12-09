/*
  COMP6100001 Software Engineering Lab - Lab Test
  Problem A: Intrusion Detection System
  Riki Awal Syahputra (2802471404)

  PIN ASSIGNMENT AND WIRING
  - D2 : digital tilt sensor output (HIGH when tilted).
         Tilt switch between 5V and D2, 10k pull-down resistor from D2 to GND,
         so the pin is never floating (LOW at rest, HIGH when tilted).
  - A0 : force sensor (FSR) in a voltage divider. FSR between 5V and A0,
         10k resistor from A0 to GND. More force = higher reading (0..1023).
  - D9 : red LED anode, cathode -> 220 ohm resistor -> GND.
  - D8 : passive piezo buzzer (+), buzzer (-) -> GND. Driven with tone()/noTone().
  - Internal EEPROM for the event log (layout below).

  NOISY INPUT APPROACH
  - Sensors are sampled every 10 ms (not every loop) so the timing is predictable.
  - The force reading is a moving average of the last 4 samples to smooth ADC noise.
  - The intrusion condition (tilt HIGH AND force > 300) must stay true continuously
    for 50 ms before ALERT, so tilt switch bounce and short force spikes are ignored.
  - Recovery needs 15 s of continuous safe readings, and any unsafe reading restarts
    that timer, so brief safe readings cannot end the alert or create a duplicate log.
*/

#include <EEPROM.h>

// ---------------- Pins ----------------
const uint8_t PIN_TILT   = 2;
const uint8_t PIN_FORCE  = A0;
const uint8_t PIN_BUZZER = 8;
const uint8_t PIN_LED    = 9;

// ---------------- Thresholds and timing (ms) ----------------
const int           FORCE_THRESHOLD     = 300;    // intrusion when force > 300
const unsigned long SENSOR_INTERVAL     = 10;     // sample sensors every 10 ms
const unsigned long CONFIRM_TIME        = 50;     // condition must hold 50 ms
const unsigned long RECOVERY_TIME       = 15000;  // safe for 15 s to recover
const unsigned long LED_TOGGLE_INTERVAL = 250;    // toggle every 250 ms = 2 cycles/s
const unsigned long BUZZER_PERIOD       = 1000;   // one buzzer pulse every 1000 ms
const unsigned long BUZZER_PULSE        = 300;    // each pulse is 300 ms
const unsigned int  BUZZER_FREQ         = 2000;   // Hz
const uint8_t       FORCE_SAMPLES       = 4;      // moving average window

// ---------------- EEPROM layout (non-overlapping fields) ----------------
// addr 0..1  : magic number   (uint16_t) -> tells us the record was written by this program
// addr 2..5  : eventCount     (uint32_t)
// addr 6..9  : lastEventTime  (uint32_t) -> millis() uptime within that boot, not a calendar time
// addr 10    : checksum       (uint8_t)  -> over eventCount + lastEventTime
const int      ADDR_MAGIC       = 0;
const int      ADDR_EVENT_COUNT = 2;
const int      ADDR_LAST_TIME   = 6;
const int      ADDR_CHECKSUM    = 10;
const uint16_t EEPROM_MAGIC     = 0xA55A;

// ---------------- System state ----------------
enum SystemState { STATE_MONITORING, STATE_ALERT };
SystemState state = STATE_MONITORING;

// sensor data
int     forceBuf[FORCE_SAMPLES];
uint8_t forceIndex = 0;
int     forceAvg = 0;
bool    tiltHigh = false;
bool    intrusionRaw = false;        // condition true on the latest sample
bool    intrusionConfirmed = false;  // condition true continuously for CONFIRM_TIME

// timers (every activity has its own timestamp)
unsigned long lastSensorTime   = 0;
unsigned long unsafeStartTime  = 0;
unsigned long safeStartTime    = 0;
unsigned long ledLastToggle    = 0;
unsigned long buzzerCycleStart = 0;

bool ledOn       = false;
bool buzzerOn    = false;
bool eventLogged = false;   // logging latch, rearmed only after stable recovery

// copy of the EEPROM record in RAM
uint32_t eventCount    = 0;
uint32_t lastEventTime = 0;

// ============================================================
// EEPROM helpers
// ============================================================

// Simple XOR checksum over the two data fields. The 0x5A salt makes an
// all-zero record invalid as well.
uint8_t calcChecksum(uint32_t count, uint32_t t) {
  uint8_t sum = 0x5A;
  const uint8_t *p = (const uint8_t *)&count;
  for (uint8_t i = 0; i < sizeof(count); i++) sum ^= p[i];
  p = (const uint8_t *)&t;
  for (uint8_t i = 0; i < sizeof(t); i++) sum ^= p[i];
  return sum;
}

// Startup validation: the record is only trusted if the magic number and the
// checksum match. A new board (all bytes 0xFF) or a corrupted record is reset
// to zero. The magic number is written last so a power loss in the middle of
// initialisation leaves the record invalid instead of half written.
void loadEventLog() {
  uint16_t magic;
  uint8_t storedSum;
  EEPROM.get(ADDR_MAGIC, magic);
  EEPROM.get(ADDR_EVENT_COUNT, eventCount);
  EEPROM.get(ADDR_LAST_TIME, lastEventTime);
  EEPROM.get(ADDR_CHECKSUM, storedSum);

  bool valid = (magic == EEPROM_MAGIC) &&
               (storedSum == calcChecksum(eventCount, lastEventTime));

  if (!valid) {
    eventCount = 0;
    lastEventTime = 0;
    EEPROM.put(ADDR_EVENT_COUNT, eventCount);
    EEPROM.put(ADDR_LAST_TIME, lastEventTime);
    EEPROM.put(ADDR_CHECKSUM, calcChecksum(eventCount, lastEventTime));
    EEPROM.put(ADDR_MAGIC, EEPROM_MAGIC);
    Serial.println(F("EEPROM record invalid or empty -> initialised to 0"));
  } else {
    Serial.print(F("EEPROM valid. eventCount = "));
    Serial.print(eventCount);
    Serial.print(F(", lastEventTime (ms, previous boot) = "));
    Serial.println(lastEventTime);
  }
}

// Called once on alert entry. The eventLogged latch guarantees one record per
// distinct alert. EEPROM.put() uses update() internally, so bytes that did not
// change are not rewritten (less wear).
void logEventToEEPROM(unsigned long now) {
  if (eventLogged) return;

  eventCount++;
  lastEventTime = now;
  EEPROM.put(ADDR_EVENT_COUNT, eventCount);
  EEPROM.put(ADDR_LAST_TIME, lastEventTime);
  EEPROM.put(ADDR_CHECKSUM, calcChecksum(eventCount, lastEventTime));
  eventLogged = true;

  Serial.print(F("Event logged #"));
  Serial.print(eventCount);
  Serial.print(F(" at "));
  Serial.print(lastEventTime);
  Serial.println(F(" ms"));
}

// ============================================================
// Input: sample sensors and confirm the intrusion condition
// ============================================================
void checkSensors(unsigned long now) {
  if (now - lastSensorTime < SENSOR_INTERVAL) return;   // own sampling timer
  lastSensorTime = now;

  // force: moving average of the last FORCE_SAMPLES readings
  forceBuf[forceIndex] = analogRead(PIN_FORCE);
  forceIndex = (forceIndex + 1) % FORCE_SAMPLES;
  long sum = 0;
  for (uint8_t i = 0; i < FORCE_SAMPLES; i++) sum += forceBuf[i];
  forceAvg = sum / FORCE_SAMPLES;

  tiltHigh = (digitalRead(PIN_TILT) == HIGH);
  bool unsafeNow = tiltHigh && (forceAvg > FORCE_THRESHOLD);

  // confirmation: start the timer on the rising edge, confirm after 50 ms
  if (unsafeNow) {
    if (!intrusionRaw) unsafeStartTime = now;
    intrusionConfirmed = (now - unsafeStartTime >= CONFIRM_TIME);
  } else {
    intrusionConfirmed = false;
  }
  intrusionRaw = unsafeNow;
}

// ============================================================
// State handling
// ============================================================

// MONITORING -> ALERT. The warning starts immediately on entry and the
// event is logged once.
void triggerAlert(unsigned long now) {
  state = STATE_ALERT;
  safeStartTime = now;

  ledOn = true;
  digitalWrite(PIN_LED, HIGH);
  ledLastToggle = now;

  buzzerOn = true;
  tone(PIN_BUZZER, BUZZER_FREQ);
  buzzerCycleStart = now;

  Serial.println(F("ALERT: tilt HIGH and force > 300 confirmed for 50 ms"));
  logEventToEEPROM(now);
}

// ALERT -> MONITORING after 15 s of continuous safe readings.
// Outputs off and the logging latch is rearmed for the next distinct event.
void recoverSystem() {
  state = STATE_MONITORING;
  ledOn = false;
  digitalWrite(PIN_LED, LOW);
  buzzerOn = false;
  noTone(PIN_BUZZER);
  intrusionConfirmed = false;
  eventLogged = false;
  Serial.println(F("Recovered: safe for 15 s, logging rearmed"));
}

void updateSystemState(unsigned long now) {
  switch (state) {
    case STATE_MONITORING:
      if (intrusionConfirmed) triggerAlert(now);
      break;

    case STATE_ALERT:
      // any unsafe reading during recovery restarts the safe timer
      if (intrusionRaw) {
        safeStartTime = now;
      } else if (now - safeStartTime >= RECOVERY_TIME) {
        recoverSystem();
      }
      break;
  }
}

// ============================================================
// Output: LED and buzzer, each with its own timer
// ============================================================
void updateAlarmOutputs(unsigned long now) {
  if (state != STATE_ALERT) return;

  // LED toggles every 250 ms (2 complete on/off cycles per second)
  if (now - ledLastToggle >= LED_TOGGLE_INTERVAL) {
    ledLastToggle += LED_TOGGLE_INTERVAL;   // += keeps a steady rhythm without drift
    ledOn = !ledOn;
    digitalWrite(PIN_LED, ledOn ? HIGH : LOW);
  }

  // Buzzer: 300 ms ON at the start of every 1000 ms cycle
  unsigned long inCycle = now - buzzerCycleStart;
  if (inCycle >= BUZZER_PERIOD) {
    buzzerCycleStart += BUZZER_PERIOD;
    tone(PIN_BUZZER, BUZZER_FREQ);
    buzzerOn = true;
  } else if (buzzerOn && inCycle >= BUZZER_PULSE) {
    noTone(PIN_BUZZER);
    buzzerOn = false;
  }
}

// ============================================================
void setup() {
  Serial.begin(9600);
  pinMode(PIN_TILT, INPUT);      // external 10k pull-down, see wiring above
  pinMode(PIN_LED, OUTPUT);
  pinMode(PIN_BUZZER, OUTPUT);
  digitalWrite(PIN_LED, LOW);
  noTone(PIN_BUZZER);

  // pre-fill the average buffer so the first samples are not averaged with zeros
  int first = analogRead(PIN_FORCE);
  for (uint8_t i = 0; i < FORCE_SAMPLES; i++) forceBuf[i] = first;
  forceAvg = first;

  loadEventLog();
  Serial.println(F("System MONITORING"));
}

void loop() {
  unsigned long now = millis();   // read once per loop, used by every task
  checkSensors(now);              // 1. input
  updateSystemState(now);         // 2. decide state
  updateAlarmOutputs(now);        // 3. outputs
}

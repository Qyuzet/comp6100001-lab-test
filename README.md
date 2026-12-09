# COMP6100001 Software Engineering Lab, Lab Test

**Problem A: Intrusion Detection System**
Riki Awal Syahputra (2802471404)

Code: [`ProblemA_IntrusionDetection/ProblemA_IntrusionDetection.ino`](ProblemA_IntrusionDetection/ProblemA_IntrusionDetection.ino)

Tinkercad: https://www.tinkercad.com/things/lknI8jnQhBn-problem-a-intrusion-detection-system-riki-awal-syahputra

## Tinkercad simulation

Tested in Tinkercad. With the force sensor above 300 and the tilt sensor tilted, the system enters ALERT, the LED flashes, the buzzer pulses and the event is logged once to EEPROM.

![Tinkercad circuit in ALERT state](tinkercad_circuit_alert.png)

![Serial monitor output](tinkercad_serial_monitor.png)

## Circuit

![Circuit Problem A](circuit_problemA.svg)

| Pin | Connected to | Notes |
|-----|--------------|-------|
| D2 | Tilt switch | Switch between 5V and D2, 10k pull-down to GND. LOW at rest, HIGH when tilted |
| A0 | Force sensor (FSR) | FSR between 5V and A0, 10k from A0 to GND. More force = higher reading |
| D9 | Red LED | LED, then 220 ohm resistor to GND |
| D8 | Passive piezo buzzer | Driven with tone() / noTone() |
| EEPROM | Internal | Event log, see layout below |

## How it works

- `loop()` reads `millis()` once and runs three tasks: `checkSensors()`, `updateSystemState()`, `updateAlarmOutputs()`. No `delay()` and no busy-wait loops.
- **Intrusion** = tilt HIGH AND force > 300. The condition must stay true for 50 ms before ALERT (debounce / confirmation).
- **ALERT** starts the warning immediately: the LED toggles every 250 ms (2 on/off cycles per second) and the buzzer plays a 300 ms pulse every 1000 ms. LED and buzzer have separate timers.
- **Logging**: on alert entry `logEventToEEPROM()` increments `eventCount` once and stores `lastEventTime = millis()` (uptime within that boot). An `eventLogged` latch blocks duplicate records.
- **Recovery**: the alert stays active until the intrusion condition has been false for 15 s continuously. Any unsafe reading restarts the safe timer. `recoverSystem()` turns off the LED and buzzer and rearms logging.
- All timing uses unsigned elapsed time (`now - start >= interval`), so it still works when `millis()` overflows.

## EEPROM layout

| Address | Field | Type |
|---------|-------|------|
| 0-1 | Magic number (0xA55A) | uint16_t |
| 2-5 | eventCount | uint32_t |
| 6-9 | lastEventTime (ms uptime) | uint32_t |
| 10 | Checksum of eventCount + lastEventTime | uint8_t |

On startup `loadEventLog()` checks the magic number and the checksum. If either one does not match (new board or corrupted data), the record is reset to 0. `EEPROM.put()` uses `update()` internally, so unchanged bytes are not rewritten.

## Noisy inputs

- Sensors are sampled every 10 ms.
- The force reading is a moving average of the last 4 samples.
- The 50 ms confirmation filters tilt switch bounce and short force spikes.
- The 15 s recovery window prevents short safe gaps from ending the alert or creating duplicate logs.

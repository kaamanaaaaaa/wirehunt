# WH-T100 Temperature Sensor - Serial Protocol Specification

Revision 1.2. This document describes the serial protocol of the fictional
WH-T100 sensor, which is what the `mock:sensor` capture source emulates. Index
it with `add_spec` to see spec-linked decoding work end to end without any
hardware.

## 1. Physical layer

| Parameter | Value |
| --- | --- |
| Interface | UART, 3.3 V logic |
| Baud rate | 115200 |
| Frame format | 8 data bits, no parity, 1 stop bit (8N1) |
| Flow control | None |
| Idle gap between frames | >= 3 ms |

Frames are delimited by the idle gap. A receiver must treat 3 ms of silence as
a frame boundary; there is no escape or byte-stuffing mechanism.

## 2. Frame format

Every frame, in both directions, has the same shape:

```
+------+---------+--------+------------------+----------+------+
| STX  | CMD     | LEN    | PAYLOAD          | CHECKSUM | ETX  |
| 0x02 | 1 byte  | 1 byte | LEN bytes        | 1 byte   | 0x03 |
+------+---------+--------+------------------+----------+------+
```

| Field | Offset | Description |
| --- | --- | --- |
| STX | 0 | Start of frame. Always `0x02`. |
| CMD | 1 | Command or report code. See section 3. |
| LEN | 2 | Number of payload bytes that follow. `0x00` to `0x20`. |
| PAYLOAD | 3 | `LEN` bytes, interpreted per CMD. |
| CHECKSUM | 3 + LEN | See section 4. |
| ETX | 4 + LEN | End of frame. Always `0x03`. |

The shortest valid frame is 5 bytes (LEN = 0). The longest is 37 bytes.

## 3. Command codes

| CMD | Direction | Name | Payload |
| --- | --- | --- | --- |
| `0x10` | Device to host | Heartbeat | 2 bytes, reserved, always `0x00 0x00` |
| `0x21` | Device to host | Temperature report | 3 bytes, see section 5 |
| `0x30` | Host to device | Read status | none |
| `0x40` | Host to device | Soft reset | 1 byte, see section 6 |
| `0x80` | Device to host | ACK | 1 byte, the CMD being acknowledged |
| `0x8F` | Device to host | NACK | 1 byte, the CMD that was rejected |

A heartbeat is emitted every 20 ms whether or not the host is listening. It is
byte-for-byte identical each time, which is why a raw log of this device is
almost entirely heartbeats.

## 4. Checksum

The checksum is the two's complement of the 8-bit sum of CMD, LEN and PAYLOAD.
STX and ETX are **not** covered.

```
checksum = (0x100 - ((CMD + LEN + sum(PAYLOAD)) & 0xFF)) & 0xFF
```

A receiver may verify by checking that `(CMD + LEN + sum(PAYLOAD) + CHECKSUM)
& 0xFF == 0`.

### 4.1 Worked example

Heartbeat frame `02 10 02 00 00 EE 03`:

- CMD = `0x10`, LEN = `0x02`, PAYLOAD = `00 00`
- Sum = 0x10 + 0x02 + 0x00 + 0x00 = 0x12
- Checksum = (0x100 - 0x12) & 0xFF = `0xEE`

## 5. Temperature report (CMD 0x21)

| Payload offset | Bytes | Description |
| --- | --- | --- |
| 0-1 | 2 | Temperature, signed 16-bit big-endian, in units of 0.01 degC |
| 2 | 1 | Status byte, see section 5.1 |

A reading of `09 2E` is 0x092E = 2350, that is **23.50 degC**.

### 5.1 Status byte

The status byte is a bit field. More than one bit may be set.

| Bit | Mask | Meaning | Action |
| --- | --- | --- | --- |
| 0 | `0x01` | Reading valid | Normal operation. |
| 1 | `0x02` | Warm-up in progress | Reading is unreliable for the first 2 s after power-on. |
| 2 | `0x04` | **Sensor fault** | The sensing element is open circuit or shorted. The temperature field is set to `0xFFFF` and must be ignored. Check the sensor cable and connector. |
| 3 | `0x08` | Over-temperature | The reading exceeds +85.00 degC. |
| 4 | `0x10` | Calibration data lost | The device is running on factory defaults. Re-calibrate. |
| 5-7 | - | Reserved, always 0 | - |

### 5.2 The fault frame

`02 21 03 FF FF 04 DA 03` is a temperature report whose status byte is `0x04`,
that is a **sensor fault**, with the temperature field set to `0xFFFF` to mark
it invalid. This is the single most common frame to see on a field failure, and
seeing `FF FF` in the temperature field without checking the status byte is the
usual cause of a misdiagnosis: the sensor is not reading -0.01 degC, it is not
reading at all.

## 6. Soft reset (CMD 0x40)

Payload is one byte:

| Value | Effect |
| --- | --- |
| `0x00` | Restart the measurement loop. Calibration is retained. |
| `0x01` | Restart and clear the fault latch. |
| `0xA5` | **Factory reset.** Erases calibration data. Irreversible. |

The device replies with ACK (`0x80`) before acting, or NACK (`0x8F`) if the
payload value is not one of the above.

A soft reset with payload `0x00` is frame `02 40 01 00 BF 03`.

## 7. Diagnostic procedure

1. Confirm heartbeats are arriving at roughly 50 per second. If they are not,
   the problem is the physical layer: baud rate, wiring, or power.
2. Read the status byte of the most recent `0x21` report.
3. If bit 2 (sensor fault) is set, the fault is in the sensing element or its
   cable, not in the controller. Replacing the controller will not fix it.
4. If bit 4 (calibration lost) is set, readings are inaccurate but present;
   re-calibrate rather than replace.
5. A soft reset with payload `0x01` clears a latched fault. If the fault
   returns within a few seconds, it is a real hardware failure.

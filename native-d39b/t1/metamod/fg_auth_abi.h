#pragma once
#ifdef __cplusplus
extern "C" {
#endif
int fg_auth_start(const char *bind, const char *pki_directory, const char *approved_registry);
int fg_auth_status(void);
void fg_auth_frame_health(unsigned int second);
int fg_auth_stop(void);
// out: [global, player, native, proof, integrity, resource], 6 bytes.
// 0 success, -1 unavailable, -2 invalid, -3 busy, -4 panic/poison.
// No waiting on locks. Output zeroed on failure with valid 6-byte buffer.
int fg_auth_snapshot(const char *id, unsigned int id_len, unsigned char *out, unsigned int out_len);
// LAB08 read-only diagnostic: status, profile, seven big-endian u16 counts; out_len=16.
int fg_auth_loaded_snapshot(const char *id, unsigned int id_len, unsigned char *out, unsigned int out_len);
// Native-only experimental runtime; legacy fg_auth_start is unchanged.
int fg_auth_start_native(const char *bind, const char *pki_directory, const char *approved_registry);
// id: 32 lowercase hex ASCII, unique per connection; ip: four IPv4 octets.
// port: host-order 0..65535; create: 0=check, 1=issue/repeat challenge.
// out[33]: state 1=challenge (32 ASCII bytes), 2=bound, 3=not bound, 4=expired.
// Return 0=success, -1=unavailable/wrong runtime, -2=invalid, -3=busy, -4=panic/poison.
int fg_auth_gate_step(const char *id, unsigned int id_len, const unsigned char *ip,
                      unsigned int ip_len, unsigned int port, unsigned int create,
                      unsigned char *out, unsigned int out_len);
// Idempotent. Caller must never reuse a retired connection identifier.
int fg_auth_gate_revoke(const char *id, unsigned int id_len);
#ifdef __cplusplus
}
#endif

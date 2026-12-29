// Leak detection is off for every ASan target in the fleet (SPEC §6.2 item 15); ASan itself stays on.
// build.sh compiles this and links it into every fuzz binary via RUSTFLAGS.
int __lsan_is_turned_off(void) { return 1; }

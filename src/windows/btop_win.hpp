// SPDX-License-Identifier: Apache-2.0
// Windows platform layer: console, exit handling, paths. Free of <windows.h> on purpose.

#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <thread>

namespace Win {
	//* Save console state (restored at exit), enable VT and UTF-8 output
	void init();

	//* Switch console to raw VT input, returns false if stdin/stdout isn't a console
	bool term_init();
	void term_restore();
	bool term_size(int& width, int& height);

	//* Wait for keyboard/mouse input and put it in <input> as UTF-8, false on timeout, resize or interrupt
	bool poll_input(std::string& input, uint64_t timeout_ms);
	void interrupt_input();

	//* <on_quit> runs in a system thread for CTRL-C, close, logoff and shutdown, <on_crash> before the process dies
	void set_exit_handlers(void (*on_quit)(), void (*on_crash)());

	//* Join with timeout, detaches the thread and returns false if it's still running after <ms>
	bool join_thread(std::thread& thread, unsigned ms);

	//* Uptime in microseconds excluding suspend
	uint64_t uptime_micros();

	std::string hostname();

	std::filesystem::path exe_dir();

	//* Directory of the executable if writable (portable install), otherwise %LOCALAPPDATA%\btop4win
	std::filesystem::path config_dir();

	std::string to_utf8(std::wstring_view str);

	//* Decode one UTF-8 character at <pos> and advance <pos>, invalid bytes are returned as is
	char32_t decode_utf8(std::string_view str, size_t& pos);

	//* Split "C:\100", "C:100" or "C:\:100" in mount name ("C:\") and speed, both empty if malformed
	std::pair<std::string, std::string> split_io_speed(std::string_view entry);

	//* Closest Windows priority class for a nice value
	uint32_t nice_to_class(int nice);
}

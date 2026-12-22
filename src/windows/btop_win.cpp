// SPDX-License-Identifier: Apache-2.0

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "user32.lib")

#include <fcntl.h>
#include <io.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <limits>

#include "btop_win.hpp"
#include "unistd.h"

namespace fs = std::filesystem;

extern "C" NTSTATUS NTAPI NtSuspendProcess(HANDLE process);
extern "C" NTSTATUS NTAPI NtResumeProcess(HANDLE process);

namespace {
	HANDLE con_in{}, con_out{};
	DWORD old_in_mode{}, old_out_mode{};
	UINT old_out_cp{};
	bool saved_in{}, saved_out{};

	HANDLE input_event = CreateEventW(nullptr, FALSE, FALSE, nullptr);

	void (*quit_handler)(){};
	void (*crash_handler)(){};

	void restore_console() {
		if (saved_in) SetConsoleMode(con_in, old_in_mode);
		if (saved_out) {
			SetConsoleMode(con_out, old_out_mode);
			SetConsoleOutputCP(old_out_cp);
		}
	}

	BOOL WINAPI ctrl_handler(DWORD type) {
		if (quit_handler == nullptr) return FALSE;
		quit_handler();
		//? The process is killed when this returns for these events, give main thread time to save config
		if (type == CTRL_CLOSE_EVENT or type == CTRL_LOGOFF_EVENT or type == CTRL_SHUTDOWN_EVENT) Sleep(5000);
		return TRUE;
	}

	void crash_once() {
		static std::atomic_flag crashed;
		if (not crashed.test_and_set() and crash_handler != nullptr) crash_handler();
		restore_console();
	}

	LONG WINAPI exception_filter(EXCEPTION_POINTERS*) {
		crash_once();
		return EXCEPTION_CONTINUE_SEARCH;
	}

	void abort_handler(int) {
		crash_once();
	}

	bool writable(const fs::path& dir) {
		const auto probe = dir / ("btop_" + std::to_string(GetCurrentProcessId()) + ".tmp");
		const HANDLE file = CreateFileW(probe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
			FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
		if (file == INVALID_HANDLE_VALUE) return false;
		CloseHandle(file);
		return true;
	}

	int fail(int err) {
		errno = err;
		return -1;
	}

	int last_error_to_errno() {
		switch (GetLastError()) {
			case ERROR_ACCESS_DENIED: return EPERM;
			case ERROR_INVALID_PARAMETER: return ESRCH;
			default: return EIO;
		}
	}
}

int kill(pid_t pid, int sig) {
	if (pid <= 0) return fail(ESRCH);
	DWORD access;
	switch (sig) {
		case 0:			access = PROCESS_QUERY_LIMITED_INFORMATION; break;
		case SIGTERM:
		case SIGKILL:	access = PROCESS_TERMINATE; break;
		case SIGSTOP:
		case SIGCONT:	access = PROCESS_SUSPEND_RESUME; break;
		default:		return fail(EINVAL);
	}

	if (sig == SIGTERM) {
		//? Ask nicely if process has visible windows, same as Task Manager's "End task"
		struct search { DWORD pid; bool posted; } find { static_cast<DWORD>(pid), false };
		EnumWindows([](HWND window, LPARAM param) -> BOOL {
			auto& f = *reinterpret_cast<search*>(param);
			DWORD window_pid{};
			GetWindowThreadProcessId(window, &window_pid);
			if (window_pid == f.pid and IsWindowVisible(window) and GetWindow(window, GW_OWNER) == nullptr
			and PostMessageW(window, WM_CLOSE, 0, 0)) f.posted = true;
			return TRUE;
		}, reinterpret_cast<LPARAM>(&find));
		if (find.posted) return 0;
	}

	const HANDLE process = OpenProcess(access, FALSE, pid);
	if (process == nullptr) return fail(last_error_to_errno());

	int err = 0;
	if (sig == SIGTERM or sig == SIGKILL) {
		if (not TerminateProcess(process, 1)) err = last_error_to_errno();
	}
	else if (sig == SIGSTOP or sig == SIGCONT) {
		if ((sig == SIGSTOP ? NtSuspendProcess(process) : NtResumeProcess(process)) < 0) err = EPERM;
	}
	CloseHandle(process);
	return err == 0 ? 0 : fail(err);
}

namespace Win {
	void init() {
		con_in = GetStdHandle(STD_INPUT_HANDLE);
		con_out = GetStdHandle(STD_OUTPUT_HANDLE);
		saved_in = GetConsoleMode(con_in, &old_in_mode);
		saved_out = GetConsoleMode(con_out, &old_out_mode);
		if (saved_out) {
			old_out_cp = GetConsoleOutputCP();
			SetConsoleOutputCP(CP_UTF8);
			SetConsoleMode(con_out, old_out_mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
		}
		std::atexit(restore_console);
		std::at_quick_exit(restore_console);
	}

	bool term_init() {
		if (not saved_in or not saved_out) return false;
		if (not SetConsoleMode(con_in, ENABLE_VIRTUAL_TERMINAL_INPUT | ENABLE_WINDOW_INPUT | ENABLE_EXTENDED_FLAGS | ENABLE_PROCESSED_INPUT))
			return false;
		//? Hand complete UTF-8 frames straight to the console instead of the slow per character text mode conversion
		_setmode(_fileno(stdout), _O_BINARY);
		std::setvbuf(stdout, nullptr, _IOFBF, 1 << 16);
		return true;
	}

	void term_restore() {
		if (saved_in) SetConsoleMode(con_in, old_in_mode);
	}

	bool term_size(int& width, int& height) {
		CONSOLE_SCREEN_BUFFER_INFO info;
		if (not GetConsoleScreenBufferInfo(con_out, &info)) return false;
		width = info.srWindow.Right - info.srWindow.Left + 1;
		height = info.srWindow.Bottom - info.srWindow.Top + 1;
		return true;
	}

	bool poll_input(std::string& input, uint64_t timeout_ms) {
		const HANDLE handles[] = { input_event, con_in };
		const bool forever = timeout_ms == std::numeric_limits<uint64_t>::max();
		const uint64_t deadline = forever ? 0 : GetTickCount64() + timeout_ms;

		for (;;) {
			const uint64_t now = GetTickCount64();
			const DWORD wait = forever ? INFINITE : static_cast<DWORD>(deadline > now ? std::min<uint64_t>(deadline - now, INFINITE - 1) : 0);
			if (WaitForMultipleObjects(2, handles, FALSE, wait) != WAIT_OBJECT_0 + 1) return false;

			std::wstring text;
			bool resized = false;
			DWORD count{};
			while (GetNumberOfConsoleInputEvents(con_in, &count) and count > 0) {
				INPUT_RECORD records[128];
				if (not ReadConsoleInputW(con_in, records, 128, &count)) break;
				for (DWORD i = 0; i < count; i++) {
					if (records[i].EventType == WINDOW_BUFFER_SIZE_EVENT) resized = true;
					if (records[i].EventType != KEY_EVENT) continue;
					const auto& key = records[i].Event.KeyEvent;
					//? Alt + numpad characters arrive when Alt is released
					if ((not key.bKeyDown and key.wVirtualKeyCode != VK_MENU) or key.uChar.UnicodeChar == 0) continue;
					text.append(std::max<WORD>(1, key.wRepeatCount), key.uChar.UnicodeChar == L'\r' ? L'\n' : key.uChar.UnicodeChar);
				}
			}
			if (not text.empty()) {
				input = to_utf8(text);
				return true;
			}
			if (resized) return false;
		}
	}

	void interrupt_input() {
		SetEvent(input_event);
	}

	void set_exit_handlers(void (*on_quit)(), void (*on_crash)()) {
		quit_handler = on_quit;
		crash_handler = on_crash;
		SetConsoleCtrlHandler(ctrl_handler, TRUE);
		SetUnhandledExceptionFilter(exception_filter);
		std::signal(SIGABRT, abort_handler);
	}

	bool join_thread(std::thread& thread, unsigned ms) {
		if (WaitForSingleObject(thread.native_handle(), ms) == WAIT_OBJECT_0) {
			thread.join();
			return true;
		}
		thread.detach();
		return false;
	}

	uint64_t uptime_micros() {
		ULONGLONG time{};
		QueryUnbiasedInterruptTime(&time);
		return time / 10;
	}

	std::string hostname() {
		wchar_t name[256];
		DWORD size = 256;
		return GetComputerNameExW(ComputerNameDnsHostname, name, &size) ? to_utf8({name, size}) : "";
	}

	fs::path exe_dir() {
		std::wstring path(MAX_PATH, L'\0');
		for (;;) {
			const DWORD len = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
			if (len == 0) return {};
			if (len < path.size()) {
				path.resize(len);
				return fs::path(path).parent_path();
			}
			path.resize(path.size() * 2);
		}
	}

	fs::path config_dir() {
		const auto portable = exe_dir();
		if (not portable.empty() and writable(portable)) return portable;

		const wchar_t* appdata = _wgetenv(L"LOCALAPPDATA");
		if (appdata == nullptr) return {};
		const auto dir = fs::path(appdata) / "btop4win";
		std::error_code err;
		fs::create_directories(dir, err);
		if (not fs::is_directory(dir, err)) return {};
		//? First run without write access next to the executable: start from the config found there
		if (fs::exists(portable / "btop.conf", err)) fs::copy_file(portable / "btop.conf", dir / "btop.conf", fs::copy_options::skip_existing, err);
		return dir;
	}

	std::string to_utf8(std::wstring_view str) {
		if (str.empty()) return {};
		const int len = WideCharToMultiByte(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), nullptr, 0, nullptr, nullptr);
		std::string out(len, '\0');
		WideCharToMultiByte(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), out.data(), len, nullptr, nullptr);
		return out;
	}

	char32_t decode_utf8(std::string_view str, size_t& pos) {
		const auto lead = static_cast<unsigned char>(str[pos++]);
		const int extra = lead >= 0xF0 ? 3 : lead >= 0xE0 ? 2 : lead >= 0xC0 ? 1 : 0;
		if (extra == 0 or pos + extra > str.size()) return lead;
		char32_t out = lead & (0x3F >> extra);
		for (int i = 0; i < extra; i++) {
			const auto next = static_cast<unsigned char>(str[pos + i]);
			if ((next & 0xC0) != 0x80) return lead;
			out = (out << 6) | (next & 0x3F);
		}
		pos += extra;
		return out;
	}

	std::pair<std::string, std::string> split_io_speed(std::string_view entry) {
		const auto split = entry.find_last_of(":\\");
		if (split == entry.npos) return {};
		std::string name { entry.substr(0, split) }, speed { entry.substr(split + 1) };
		if (name.ends_with('\\')) name.pop_back();
		if (name.ends_with(':')) name.pop_back();
		if (speed.empty() or not std::ranges::all_of(speed, [](unsigned char c) { return std::isdigit(c); })) return {};
		if (name.size() == 1 and std::isalpha(static_cast<unsigned char>(name[0])))
			name = std::string(1, static_cast<char>(std::toupper(static_cast<unsigned char>(name[0])))) + ":\\";
		//? "swap" is the only disk without a drive letter
		else if (name != "swap") return {};
		return { name, speed };
	}

	//? Same thresholds as libuv, but never sets REALTIME since it can freeze the machine
	uint32_t nice_to_class(int nice) {
		if (nice >= 15) return IDLE_PRIORITY_CLASS;
		if (nice >= 5) return BELOW_NORMAL_PRIORITY_CLASS;
		if (nice > -5) return NORMAL_PRIORITY_CLASS;
		if (nice > -12) return ABOVE_NORMAL_PRIORITY_CLASS;
		return HIGH_PRIORITY_CLASS;
	}
}

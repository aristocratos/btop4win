/* Copyright 2021 Aristocratos (jakob@qvantnet.com)

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

	   http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.

indent = tab
tab-size = 4
*/

#include <memory>
#include <unordered_map>

#include "btop_services.hpp"
#include "btop_win.hpp"
#include "../btop_log.hpp"

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#undef ERROR
#pragma comment(lib, "Advapi32.lib")

using std::string, std::vector;

namespace Services {
	const vector<string> sort_vector = { "service", "caption", "status", "memory", "cpu direct", "cpu lazy" };
	const vector<string> start_types = { "Auto", "Manual", "Disabled" };

	namespace {
		struct service_closer { void operator()(SC_HANDLE h) const { CloseServiceHandle(h); } };
		using Service = std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, service_closer>;

		std::wstring to_wide(const string& str) {
			std::wstring out(str.size(), L'\0');
			out.resize(MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), out.data(), static_cast<int>(out.size())));
			return out;
		}

		Service open(const string& name, DWORD access) {
			const Service manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
			return Service(manager ? OpenServiceW(manager.get(), to_wide(name).c_str(), access) : nullptr);
		}

		string status_text(DWORD state) {
			switch (state) {
				case SERVICE_RUNNING: return "Running";
				case SERVICE_STOPPED: return "Stopped";
				case SERVICE_PAUSED: return "Paused";
				case SERVICE_START_PENDING: return "Starting";
				case SERVICE_STOP_PENDING: return "Stopping";
				case SERVICE_PAUSE_PENDING: return "Pausing";
				case SERVICE_CONTINUE_PENDING: return "Resuming";
				default: return "Unknown";
			}
		}

		template <typename T, typename F>
		const T* query(vector<std::byte>& buffer, F&& func) {
			DWORD size{};
			func(nullptr, 0, &size);
			buffer.resize(size);
			return size >= sizeof(T) and func(reinterpret_cast<BYTE*>(buffer.data()), size, &size) ? reinterpret_cast<const T*>(buffer.data()) : nullptr;
		}
	}

	auto collect(const vector<Proc::proc_info>& procs) -> vector<Proc::proc_info>& {
		static vector<Proc::proc_info> services;
		static std::unordered_map<string, size_t> ids;
		static vector<std::byte> buffer(256 << 10);

		const Service manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE));
		if (not manager) {
			Logger::error("Failed to open service manager: {}", error_text(GetLastError()));
			return services;
		}
		DWORD needed{}, count{};
		for (;;) {
			DWORD resume{};
			if (EnumServicesStatusExW(manager.get(), SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, reinterpret_cast<BYTE*>(buffer.data()),
				static_cast<DWORD>(buffer.size()), &needed, &count, &resume, nullptr)) break;
			if (GetLastError() != ERROR_MORE_DATA) {
				Logger::error("Failed to list services: {}", error_text(GetLastError()));
				return services;
			}
			buffer.resize(buffer.size() + needed);
		}

		std::unordered_map<size_t, const Proc::proc_info*> by_pid;
		for (const auto& p : procs) by_pid[p.pid] = &p;

		services.clear();
		const auto* items = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
		for (DWORD i = 0; i < count; i++) {
			const auto& status = items[i].ServiceStatusProcess;
			Proc::proc_info service;
			service.name = Win::to_utf8(items[i].lpServiceName);
			service.pid = ids.try_emplace(service.name, 0x40000000 + ids.size()).first->second;
			service.cmd = Win::to_utf8(items[i].lpDisplayName);
			service.user = status_text(status.dwCurrentState);
			service.ppid = status.dwProcessId;
			if (const auto it = by_pid.find(status.dwProcessId); status.dwProcessId != 0 and it != by_pid.end()) {
				const auto& p = *it->second;
				service.threads = p.threads;
				service.mem = p.mem;
				service.cpu_p = p.cpu_p;
				service.cpu_c = p.cpu_c;
				service.cpu_s = p.cpu_s;
				service.p_nice = p.p_nice;
			}
			services.push_back(std::move(service));
		}
		return services;
	}

	service_config get_config(const string& name) {
		service_config out;
		const auto service = open(name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
		if (not service) return out;

		vector<std::byte> buffer;
		if (const auto* config = query<QUERY_SERVICE_CONFIGW>(buffer, [&](BYTE* data, DWORD size, DWORD* needed) {
			return QueryServiceConfigW(service.get(), reinterpret_cast<QUERY_SERVICE_CONFIGW*>(data), size, needed); })) {
			out.start = config->dwStartType == SERVICE_AUTO_START ? "Auto" : config->dwStartType == SERVICE_DEMAND_START ? "Manual" : "Disabled";
			if (config->lpServiceStartName != nullptr) out.owner = Win::to_utf8(config->lpServiceStartName);
			//? "NT AUTHORITY\LocalService" -> "LocalService"
			out.owner.erase(0, out.owner.find_last_of('\\') + 1);
		}
		if (const auto* config = query<SERVICE_DESCRIPTIONW>(buffer, [&](BYTE* data, DWORD size, DWORD* needed) {
			return QueryServiceConfig2W(service.get(), SERVICE_CONFIG_DESCRIPTION, data, size, needed); }); config != nullptr and config->lpDescription != nullptr)
			out.description = Win::to_utf8(config->lpDescription);

		SERVICE_STATUS status;
		out.can_pause = QueryServiceStatus(service.get(), &status) and (status.dwControlsAccepted & SERVICE_ACCEPT_PAUSE_CONTINUE);
		return out;
	}

	Action next_action(const string& name, bool pause) {
		const auto service = open(name, SERVICE_QUERY_STATUS);
		SERVICE_STATUS status{};
		if (service) QueryServiceStatus(service.get(), &status);
		if (pause) return status.dwCurrentState == SERVICE_PAUSED ? Action::Continue : Action::Pause;
		return status.dwCurrentState == SERVICE_STOPPED ? Action::Start : Action::Stop;
	}

	unsigned long control(const string& name, Action action) {
		const auto service = open(name, action == Action::Start ? SERVICE_START : action == Action::Stop ? SERVICE_STOP : SERVICE_PAUSE_CONTINUE);
		if (not service) return GetLastError();
		SERVICE_STATUS status;
		const bool ok = action == Action::Start ? StartServiceW(service.get(), 0, nullptr)
			: ControlService(service.get(), action == Action::Stop ? SERVICE_CONTROL_STOP : action == Action::Pause ? SERVICE_CONTROL_PAUSE : SERVICE_CONTROL_CONTINUE, &status);
		return ok ? ERROR_SUCCESS : GetLastError();
	}

	unsigned long set_start(const string& name, const string& start_type) {
		const auto service = open(name, SERVICE_CHANGE_CONFIG);
		if (not service) return GetLastError();
		const DWORD type = start_type == "Auto" ? SERVICE_AUTO_START : start_type == "Manual" ? SERVICE_DEMAND_START : SERVICE_DISABLED;
		return ChangeServiceConfigW(service.get(), SERVICE_NO_CHANGE, type, SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr)
			? ERROR_SUCCESS : GetLastError();
	}

	string error_text(unsigned long error) {
		wchar_t text[256];
		DWORD size = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, error, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), text, 256, nullptr);
		if (size == 0) size = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, error, 0, text, 256, nullptr);
		while (size > 0 and iswspace(text[size - 1])) size--;
		return size > 0 ? Win::to_utf8({text, size}) : "Error " + std::to_string(error);
	}
}

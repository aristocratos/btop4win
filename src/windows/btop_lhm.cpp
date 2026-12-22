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

#include <chrono>
#include <mutex>
#include <numeric>
#include <thread>

#include "btop_lhm.hpp"
#include "btop_win.hpp"
#include "../btop_config.hpp"
#include "../btop_log.hpp"
#include "../btop_shared.hpp"
#include "../btop_tools.hpp"

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#undef ERROR

using std::string;

namespace Lhm {
	namespace {
		using fetch_func = string (*)();
		fetch_func fetch_values{}, fetch_report{};
		std::mutex mutex;
		readings current;

		//* Name decoration of "std::string <name>()", the DLL has no undecorated exports
		fetch_func find(HMODULE dll, const string& name) {
			const string decorated = "?" + name + "@@YA?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@XZ";
			return reinterpret_cast<fetch_func>(GetProcAddress(dll, decorated.c_str()));
		}

		bool update() {
			auto values = parse(fetch_values());
			const std::lock_guard lock(mutex);
			values.temp_max = current.temp_max;
			current = std::move(values);
			return current.package > 0;
		}
	}

	readings parse(const string& values) {
		readings out;
		int cpu = 0, system = 0;
		bool is_gpu = false;
		for (const auto& line : Tools::ssplit(values, '\n')) {
			const auto fields = Tools::ssplit(line, '\t');
			if (fields.size() < 3) continue;
			const auto& name = fields[0];
			if (name == "Hardware") is_gpu = fields[2].contains("Gpu");
			if (is_gpu or fields[1] != "Temperature") continue;

			//? Value is missing or not a number for some sensors
			const int temp = std::atoi(fields[2].c_str());
			if (temp <= 0) continue;
			if (name.starts_with("CPU Core #") ? not name.contains("TjMax") : name.starts_with("CCD") and name.size() > 3 and isdigit(name[3])) out.cores.push_back(temp);
			else if (out.package == 0 and (name.starts_with("CPU Package") or name.starts_with("Core (Tctl"))) out.package = temp;
			else if (name == "CPU") cpu = temp;
			else if (name == "System") system = temp;
		}
		if (out.package == 0) {
			out.package = cpu > 0 ? cpu : not out.cores.empty() ? std::accumulate(out.cores.begin(), out.cores.end(), 0) / static_cast<int>(out.cores.size()) : system;
		}
		return out;
	}

	int parse_temp_max(const string& report) {
		//? "TjMax [°C] : 100 : 100" as parameter below a cpu temperature sensor
		bool cpu_sensor = false;
		for (const auto& line : Tools::ssplit(report.substr(std::min(report.find("Parameters"), report.size())), '\n')) {
			if (line.contains("CPU Core") or line.contains("CPU Package")) cpu_sensor = true;
			else if (cpu_sensor and line.contains("TjMax")) return std::atoi(line.substr(line.find_last_of(':') + 1).c_str());
			else if (not line.contains('+')) cpu_sensor = false;
		}
		return 0;
	}

	bool init() {
		const auto dll = LoadLibraryExW((Win::exe_dir() / "CPPdll.dll").c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
		if (dll == nullptr) return false;
		fetch_values = find(dll, "FetchLHMValues");
		fetch_report = find(dll, "FetchLHMReport");
		if (fetch_values == nullptr or fetch_report == nullptr) {
			Logger::error("CPPdll.dll doesn't have the expected functions, LibreHardwareMonitor is disabled.");
			return false;
		}
		try {
			current.temp_max = parse_temp_max(fetch_report());
			if (not update()) {
				Logger::warning("LibreHardwareMonitor found no cpu temperature, it usually needs administrator rights.");
				return false;
			}
		}
		catch (...) { //? .NET exceptions aren't derived from std::exception
			Logger::error("LibreHardwareMonitor failed to start.");
			return false;
		}

		//? Never joined, a query can't be interrupted
		std::thread([] {
			try {
				while (not Global::quitting) {
					std::this_thread::sleep_for(std::chrono::milliseconds(Config::getI("update_ms")));
					update();
				}
			}
			catch (...) {
				Logger::error("LibreHardwareMonitor stopped working.");
				const std::lock_guard lock(mutex);
				current = {};
			}
		}).detach();
		return true;
	}

	readings get() {
		const std::lock_guard lock(mutex);
		return current;
	}
}

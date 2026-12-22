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

#include <algorithm>
#include <cmath>
#include <memory>
#include <numeric>
#include <ranges>
#include <unordered_set>

#include "../btop_config.hpp"
#include "../btop_input.hpp"
#include "../btop_log.hpp"
#include "../btop_shared.hpp"
#include "../btop_tools.hpp"
#include "btop_gpu.hpp"
#include "btop_lhm.hpp"
#include "btop_services.hpp"
#include "btop_win.hpp"

#define NOMINMAX
#define NOGDI
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <winioctl.h>
#include <iphlpapi.h>
#include <powerbase.h>
#include <psapi.h>
#include "pdh_util.hpp"
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "PowrProf.lib")
#pragma comment(lib, "Ws2_32.lib")

using std::clamp, std::cmp_equal, std::cmp_greater, std::cmp_less, std::max, std::min, std::numeric_limits, std::round;
using namespace std::literals;
using namespace Tools;
namespace rng = std::ranges;

extern "C" NTSTATUS NTAPI NtQuerySystemInformationEx(ULONG info_class, PVOID input, ULONG input_size, PVOID output, ULONG output_size, PULONG ret_size);

namespace {
	struct handle_closer { void operator()(HANDLE h) const { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); } };
	using Handle = std::unique_ptr<void, handle_closer>;

	//* Current time in 100ns units since 1601, same base as process creation times
	uint64_t file_time() {
		FILETIME time;
		GetSystemTimePreciseAsFileTime(&time);
		return (static_cast<uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
	}

	//* Debug privilege gives access to processes of other users when running elevated
	void enable_debug_privilege() {
		HANDLE raw{};
		if (not OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &raw)) return;
		const Handle token(raw);
		TOKEN_PRIVILEGES priv { .PrivilegeCount = 1 };
		if (not LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &priv.Privileges[0].Luid)) return;
		priv.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
		AdjustTokenPrivileges(token.get(), FALSE, &priv, 0, nullptr, nullptr);
		if (GetLastError() != ERROR_SUCCESS) Logger::info("Not running elevated, information about some processes will be limited.");
	}

	string reg_string(HKEY root, const wchar_t* key, const wchar_t* value) {
		wchar_t data[512];
		DWORD size = sizeof(data);
		return RegGetValueW(root, key, value, RRF_RT_REG_SZ, nullptr, data, &size) == ERROR_SUCCESS ? Win::to_utf8(data) : "";
	}
}

namespace Cpu {
	vector<long long> core_old_totals;
	vector<long long> core_old_idles;
	vector<string> available_fields = {"Auto", "total"};
	vector<string> available_sensors = {"Auto"};
	cpu_info current_cpu;
	bool got_sensors{};
	bool cpu_temp_only{};
	bool supports_watts = true;
	bool has_battery = true;
	string cpuName, cpuHz;
	tuple<int, float, long, string> current_bat;
	std::unordered_map<int, int> core_mapping;

	namespace {
		//? Same order as the values collected in collect()
		const array time_names { "user"s, "system"s, "idle"s, "irq"s, "softirq"s };
		std::unordered_map<string, long long> cpu_old = {
			{"totals", 0}, {"idles", 0}, {"user", 0}, {"system", 0}, {"idle", 0}, {"irq", 0}, {"softirq", 0}
		};

		PDH_HQUERY query{}, temp_query{};
		PDH_HCOUNTER perf_counter{}, queue_counter{}, power_counter{}, temp_counter{};
		vector<double> base_mhz, core_mhz;

		void init_counters() {
			for (int i = 0; i < Shared::coreCount; i++) {
				DWORD mhz{}, size = sizeof(mhz);
				const auto key = L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\" + std::to_wstring(i);
				RegGetValueW(HKEY_LOCAL_MACHINE, key.c_str(), L"~MHz", RRF_RT_REG_DWORD, nullptr, &mhz, &size);
				base_mhz.push_back(mhz);
			}
			core_mhz = base_mhz;

			if (PdhOpenQueryW(nullptr, 0, &query) == ERROR_SUCCESS) {
				perf_counter = pdh_add(query, L"\\Processor Information(*)\\% Processor Performance");
				queue_counter = pdh_add(query, L"\\System\\Processor Queue Length");
				power_counter = pdh_add(query, L"\\Energy Meter(*)\\Power");
			}
			else Logger::warning("Failed to open PDH query, cpu clock, power and load average will be missing.");
			supports_watts = power_counter != nullptr;

			if (PdhOpenQueryW(nullptr, 0, &temp_query) == ERROR_SUCCESS) {
				temp_counter = pdh_add(temp_query, L"\\Thermal Zone Information(*)\\Temperature");
				PdhCollectQueryData(temp_query);
				for (const auto& [zone, kelvin] : pdh_array(temp_counter)) available_sensors.push_back(zone);
			}
		}

		//* Update clocks, load average and power usage
		void collect_counters() {
			if (query == nullptr or PdhCollectQueryData(query) != ERROR_SUCCESS) return;

			//? Instances are named "<group>,<core>"
			for (const auto& [name, percent] : pdh_array(perf_counter)) {
				const auto comma = name.find(',');
				if (comma == string::npos or comma + 1 >= name.size() or not isdigit(name[0]) or not isdigit(name[comma + 1])) continue;
				size_t core = stoul(name.substr(comma + 1));
				for (WORD group = 0; group < stoul(name); group++) core += GetActiveProcessorCount(group);
				if (core < core_mhz.size() and percent > 0) core_mhz[core] = base_mhz[core] * percent / 100;
			}

			//? Load average as exponentially weighted processor queue length, same idea as psutil but for any update interval
			PDH_FMT_COUNTERVALUE queue;
			if (queue_counter != nullptr and PdhGetFormattedCounterValue(queue_counter, PDH_FMT_DOUBLE, nullptr, &queue) == ERROR_SUCCESS) {
				static uint64_t last = Win::uptime_micros();
				const uint64_t now = Win::uptime_micros();
				const double seconds = (now - last) / 1e6;
				last = now;
				for (size_t i = 0; const double period : {60.0, 300.0, 900.0}) {
					auto& load = current_cpu.load_avg[i++];
					const double weight = std::exp(-seconds / period);
					load = load * weight + queue.doubleValue * (1 - weight);
				}
			}

			//? Milliwatts per package
			if (supports_watts) {
				double watts = 0;
				bool found = false;
				for (const auto& [name, milliwatts] : pdh_array(power_counter)) {
					if (not name.ends_with("_PKG")) continue;
					found = true;
					watts += milliwatts / 1000;
				}
				//? First sample of a rate counter is always missing
				static int tries = 0;
				if (not found and ++tries > 3) supports_watts = false;
				current_cpu.usage_watts = static_cast<float>(watts);
			}
		}

		string normalize_frequency(double hz) {
			string str;
			if (hz > 999) {
				str = fmt::format("{:.1f}", hz / 1'000);
				str.resize(3);
				if (str.back() == '.') str.pop_back();
				str += " GHz";
			}
			else {
				str = fmt::format("{:.0f} MHz", hz);
			}
			return str;
		}

		size_t core_sensors{};

		//? ACPI thermal zones often report a constant or unrelated temperature, so they're only used when selected in cpu_sensor
		void update_sensors() {
			static const bool has_lhm = Config::getB("enable_ohmr") and Lhm::init();
			const auto& sensor = Config::getS("cpu_sensor");
			bool found = false;
			size_t cores = 0;
			if (has_lhm and sensor == "Auto") {
				const auto lhm = Lhm::get();
				found = lhm.package > 0;
				cores = lhm.cores.size();
				if (lhm.temp_max > 0) current_cpu.temp_max = lhm.temp_max;
				if (found) push_limited(current_cpu.temp.at(0), lhm.package, 20);
				if (cores != core_sensors) {
					core_sensors = cores;
					core_mapping = get_core_mapping();
				}
				for (const auto& [cpu, core] : core_mapping) {
					if (cmp_less(core, cores) and cmp_less(cpu + 1, current_cpu.temp.size())) push_limited(current_cpu.temp.at(cpu + 1), lhm.cores.at(core), 20);
				}
			}
			else if (sensor != "Auto" and temp_counter != nullptr and PdhCollectQueryData(temp_query) == ERROR_SUCCESS) {
				for (const auto& [zone, kelvin] : pdh_array(temp_counter)) {
					if (zone != sensor) continue;
					push_limited(current_cpu.temp.at(0), round(kelvin - 273.15), 20);
					found = true;
				}
			}
			if (found != got_sensors or cpu_temp_only != (cores == 0)) {
				got_sensors = found;
				cpu_temp_only = cores == 0;
				Global::resized = true;
				Input::interrupt();
			}
		}
	}

	string get_cpuName() {
		return trim_name(reg_string(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"ProcessorNameString"));
	}

	string get_cpuHz() {
		if (core_mhz.empty() or core_mhz.front() <= 1) return "";
		const auto& freq_mode = Config::getS("freq_mode");
		const auto [lowest, highest] = rng::minmax(core_mhz);
		if (freq_mode == "range") return normalize_frequency(lowest) + " - " + normalize_frequency(highest);
		if (freq_mode == "lowest") return normalize_frequency(lowest);
		if (freq_mode == "highest") return normalize_frequency(highest);
		if (freq_mode == "average") return normalize_frequency(std::accumulate(core_mhz.begin(), core_mhz.end(), 0.0) / core_mhz.size());
		return normalize_frequency(core_mhz.front());
	}

	//* Logical processor -> index of core sensor, empty without LibreHardwareMonitor
	auto get_core_mapping() -> std::unordered_map<int, int> {
		std::unordered_map<int, int> core_map;
		if (core_sensors == 0) return core_map;

		//? One entry per physical core
		DWORD size{};
		GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &size);
		vector<std::byte> buffer(size);
		vector<int> cpu_core(Shared::coreCount);
		int cores = 0;
		if (GetLogicalProcessorInformationEx(RelationProcessorCore, reinterpret_cast<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(buffer.data()), &size)) {
			for (DWORD offset = 0; offset < size; cores++) {
				const auto& info = *reinterpret_cast<const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(buffer.data() + offset);
				const auto& mask = info.Processor.GroupMask[0];
				int first = 0;
				for (WORD group = 0; group < mask.Group; group++) first += GetActiveProcessorCount(group);
				for (int bit = 0; bit < 64; bit++) {
					if ((static_cast<uint64_t>(mask.Mask) >> bit & 1) and first + bit < Shared::coreCount) cpu_core[first + bit] = cores;
				}
				offset += info.Size;
			}
		}
		//? Divide cores evenly if there are less sensors, like one per CCD on AMD
		for (int i = 0; i < Shared::coreCount; i++) core_map[i] = cpu_core[i] * static_cast<int>(core_sensors) / max(1, cores);

		//? Apply user set custom mapping if any
		for (const auto& split : ssplit(Config::getS("cpu_core_map"))) {
			const auto vals = ssplit(split, ':');
			if (vals.size() != 2 or not isint(vals[0]) or not isint(vals[1])) continue;
			const int change_id = stoi(vals[0]), new_id = stoi(vals[1]);
			if (core_map.contains(change_id) and cmp_less(new_id, core_sensors)) core_map[change_id] = new_id;
		}
		return core_map;
	}

	auto get_battery() -> tuple<int, float, long, string> {
		SYSTEM_POWER_STATUS power;
		SYSTEM_BATTERY_STATE state;
		//? BatteryFlag 128 = no battery, 255 = unknown
		has_battery = GetSystemPowerStatus(&power) and power.BatteryFlag < 128 and power.BatteryLifePercent <= 100;
		if (not has_battery) return {0, 0, 0, ""};

		const int percent = power.BatteryLifePercent;
		if (CallNtPowerInformation(SystemBatteryState, nullptr, 0, &state, sizeof(state)) != 0 or not state.BatteryPresent)
			return {percent, -1.0f, 0, "unknown"};

		const auto rate = static_cast<LONG>(state.Rate); //? mW, negative when discharging
		const bool known_rate = rate != 0 and rate != static_cast<LONG>(0x80000000);
		const float watts = known_rate ? std::abs(rate / 1000.0f) : -1.0f;
		string status = state.Charging ? "charging" : state.Discharging ? "discharging" : state.AcOnLine ? "full" : "unknown";
		long seconds = 0;
		if (state.Discharging and state.EstimatedTime != static_cast<DWORD>(-1)) seconds = state.EstimatedTime;
		else if (state.Charging and known_rate and state.MaxCapacity > state.RemainingCapacity)
			seconds = static_cast<long>((state.MaxCapacity - state.RemainingCapacity) * 3600.0 / std::abs(rate));
		return {percent, watts, seconds, status};
	}

	auto collect(bool no_update) -> cpu_info& {
		if (Runner::stopping or (no_update and not current_cpu.cpu_percent.at("total").empty())) return current_cpu;
		auto& cpu = current_cpu;

		collect_counters();
		if (Config::getB("show_cpu_freq")) cpuHz = get_cpuHz();

		//? One query per processor group of up to 64 cores, cores can't be hotplugged on client versions of Windows
		vector<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION> cores(Shared::coreCount);
		for (size_t offset = 0, group = 0; offset < cores.size(); group++) {
			USHORT group_id = static_cast<USHORT>(group);
			const DWORD count = GetActiveProcessorCount(group_id);
			if (count == 0 or offset + count > cores.size()
			or NtQuerySystemInformationEx(SystemProcessorPerformanceInformation, &group_id, sizeof(group_id), &cores[offset], count * sizeof(cores[0]), nullptr) < 0)
				throw std::runtime_error("Failed to get processor times");
			offset += count;
		}

		array<long long, time_names.size()> times{};
		long long totals = 0;
		for (size_t i = 0; i < cores.size(); i++) {
			//? Kernel time includes idle, dpc and interrupt time
			const long long user = cores[i].UserTime.QuadPart, idle = cores[i].IdleTime.QuadPart;
			const long long dpc = cores[i].Reserved1[0].QuadPart, interrupt = cores[i].Reserved1[1].QuadPart;
			const long long kernel = cores[i].KernelTime.QuadPart;
			for (size_t ii = 0; const auto val : { user, max(0ll, kernel - idle - dpc - interrupt), idle, interrupt, dpc }) times[ii++] += val;
			totals += user + kernel;

			const long long calc_totals = max(1ll, user + kernel - core_old_totals.at(i));
			const long long calc_idles = max(0ll, idle - core_old_idles.at(i));
			core_old_totals.at(i) = user + kernel;
			core_old_idles.at(i) = idle;
			push_limited(cpu.core_percent.at(i), clamp((long long)round((double)(calc_totals - calc_idles) * 100 / calc_totals), 0ll, 100ll), 40);
		}

		const long long calc_totals = max(1ll, totals - cpu_old.at("totals"));
		const long long calc_idles = max(0ll, times[2] - cpu_old.at("idles"));
		cpu_old.at("totals") = totals;
		cpu_old.at("idles") = times[2];
		push_limited(cpu.cpu_percent.at("total"), clamp((long long)round((double)(calc_totals - calc_idles) * 100 / calc_totals), 0ll, 100ll), width * 2);
		for (size_t i = 0; const auto& name : time_names) {
			push_limited(cpu.cpu_percent.at(name), clamp((long long)round((double)(times[i] - cpu_old.at(name)) * 100 / calc_totals), 0ll, 100ll), width * 2);
			cpu_old.at(name) = times[i++];
		}

		if (Config::getB("check_temp")) update_sensors();
		if (Config::getB("show_battery")) current_bat = get_battery();

		return cpu;
	}
}

namespace Mem {
	bool has_swap{};
	int disk_ios{};
	mem_info current_mem {};

	uint64_t get_totalMem() {
		MEMORYSTATUSEX status { .dwLength = sizeof(status) };
		if (not GlobalMemoryStatusEx(&status)) throw std::runtime_error("Failed to run GlobalMemoryStatusEx()");
		return status.ullTotalPhys;
	}

	static void collect_disks(mem_info& mem) {
		const auto free_priv = Config::getB("disk_free_priv");
		const auto only_physical = Config::getB("only_physical");
		const auto& disks_filter = Config::getS("disks_filter");
		auto& disks = mem.disks;
		disk_ios = 0;

		vector<string> filter;
		bool filter_exclude = false;
		if (not disks_filter.empty()) {
			filter = ssplit(disks_filter);
			if (not filter.empty() and filter.at(0).starts_with("exclude=")) {
				filter_exclude = true;
				filter.at(0) = filter.at(0).substr(8);
			}
		}

		vector<string> found;
		const DWORD drives = GetLogicalDrives();
		for (int i = 0; i < 26; i++) {
			if (not (drives & (1 << i))) continue;
			const string mount = string(1, static_cast<char>('A' + i)) + ":\\";
			const UINT type = GetDriveTypeA(mount.c_str());
			if (type == DRIVE_UNKNOWN or type == DRIVE_NO_ROOT_DIR) continue;
			if (only_physical and type != DRIVE_FIXED and type != DRIVE_REMOVABLE) continue;

			wchar_t label[MAX_PATH + 1]{}, fstype[MAX_PATH + 1]{};
			const std::wstring wmount(mount.begin(), mount.end());
			GetVolumeInformationW(wmount.c_str(), label, MAX_PATH + 1, nullptr, nullptr, nullptr, fstype, MAX_PATH + 1);
			const string volume = Win::to_utf8(label);

			//? Match "C:\", "C:" or volume label
			if (not filter.empty()) {
				const bool match = v_contains(filter, mount) or v_contains(filter, mount.substr(0, 2)) or (not volume.empty() and v_contains(filter, volume));
				if (match == filter_exclude) continue;
			}

			found.push_back(mount);
			auto& disk = disks[mount];
			disk.dev = mount.substr(0, 2);
			disk.name = mount.substr(0, 2) + (volume.empty() ? "" : " " + volume);
			disk.fstype = Win::to_utf8(fstype);

			ULARGE_INTEGER free_caller{}, total{}, free_total{};
			if (GetDiskFreeSpaceExW(wmount.c_str(), &free_caller, &total, &free_total) and total.QuadPart > 0) {
				disk.total = total.QuadPart;
				disk.free = free_priv ? free_total.QuadPart : free_caller.QuadPart;
				disk.used = disk.total - disk.free;
				disk.used_percent = static_cast<int>(round((double)disk.used * 100 / disk.total));
				disk.free_percent = 100 - disk.used_percent;
			}
			else disk.total = disk.free = disk.used = disk.used_percent = disk.free_percent = 0;

			//? No access rights needed for performance data
			const Handle volume_handle(CreateFileW((L"\\\\.\\" + wmount.substr(0, 2)).c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
			DISK_PERFORMANCE perf;
			DWORD returned{};
			if (volume_handle.get() == INVALID_HANDLE_VALUE
			or not DeviceIoControl(volume_handle.get(), IOCTL_DISK_PERFORMANCE, nullptr, 0, &perf, sizeof(perf), &returned, nullptr)) continue;

			disk_ios++;
			static std::unordered_map<string, int64_t> old_query_time;
			const bool first = disk.io_read.empty();
			const int64_t query_time = perf.QueryTime.QuadPart - old_query_time[mount];
			const int64_t idle_time = perf.IdleTime.QuadPart - disk.old_io.at(2);
			push_limited(disk.io_read, first ? 0ll : max(0ll, perf.BytesRead.QuadPart - disk.old_io.at(0)), width * 2);
			push_limited(disk.io_write, first ? 0ll : max(0ll, perf.BytesWritten.QuadPart - disk.old_io.at(1)), width * 2);
			push_limited(disk.io_activity, first or query_time <= 0 ? 0ll : clamp((long long)round(100.0 - idle_time * 100.0 / query_time), 0ll, 100ll), width * 2);
			disk.old_io = { perf.BytesRead.QuadPart, perf.BytesWritten.QuadPart, perf.IdleTime.QuadPart };
			old_query_time[mount] = perf.QueryTime.QuadPart;
		}

		std::erase_if(disks, [&](const auto& pair) { return not v_contains(found, pair.first); });

		//? Setup disks order in UI and add page file if enabled
		mem.disks_order = found;
		if (Config::getB("swap_disk") and has_swap) {
			mem.disks_order.insert(mem.disks_order.begin() + min<size_t>(1, found.size()), "swap");
			auto& swap = disks["swap"];
			swap.name = "swap";
			swap.fstype = "swap";
			swap.total = mem.stats.at("swap_total");
			swap.used = mem.stats.at("swap_used");
			swap.free = mem.stats.at("swap_free");
			swap.used_percent = static_cast<int>(mem.percent.at("swap_used").back());
			swap.free_percent = static_cast<int>(mem.percent.at("swap_free").back());
		}
	}

	auto collect(bool no_update) -> mem_info& {
		if (Runner::stopping or (no_update and not current_mem.percent.at("used").empty())) return current_mem;
		auto& mem = current_mem;

		PERFORMANCE_INFORMATION info;
		if (not GetPerformanceInfo(&info, sizeof(info))) throw std::runtime_error("Failed to run GetPerformanceInfo()");
		const auto total = get_totalMem();
		mem.stats.at("available") = info.PhysicalAvailable * info.PageSize;
		mem.stats.at("used") = total - min(total, mem.stats.at("available"));
		mem.stats.at("cached") = info.SystemCache * info.PageSize;
		mem.stats.at("commit") = info.CommitTotal * info.PageSize;
		for (const auto& name : mem_names) {
			const auto limit = max<uint64_t>(1, name == "commit" ? info.CommitLimit * info.PageSize : total);
			push_limited(mem.percent.at(name), min(100.0, round((double)mem.stats.at(name) * 100 / limit)), width * 2);
		}

		//? Page files
		struct { uint64_t total, used; } pages {};
		EnumPageFilesW([](LPVOID context, PENUM_PAGE_FILE_INFORMATION file, LPCWSTR) -> BOOL {
			auto& sum = *static_cast<decltype(pages)*>(context);
			sum.total += file->TotalSize;
			sum.used += file->TotalInUse;
			return TRUE;
		}, &pages);
		has_swap = Config::getB("show_swap") and pages.total > 0;
		if (has_swap) {
			mem.stats.at("swap_total") = pages.total * info.PageSize;
			mem.stats.at("swap_used") = pages.used * info.PageSize;
			mem.stats.at("swap_free") = (pages.total - pages.used) * info.PageSize;
			for (const auto& name : swap_names)
				push_limited(mem.percent.at(name), round((double)mem.stats.at(name) * 100 / mem.stats.at("swap_total")), width * 2);
		}

		if (Config::getB("show_disks")) collect_disks(mem);
		return mem;
	}
}

namespace Net {
	std::unordered_map<string, net_info> current_net;
	net_info empty_net = {};
	vector<string> interfaces;
	string selected_iface;
	std::unordered_map<string, uint64_t> graph_max = { {"download", {}}, {"upload", {}} };
	std::unordered_map<string, array<int, 2>> max_count = { {"download", {}}, {"upload", {}} };
	bool rescale{true};
	uint64_t timestamp{};

	auto collect(bool no_update) -> net_info& {
		if (Runner::stopping) return empty_net;
		auto& net = current_net;
		auto& config_iface = Config::getS("net_iface");
		auto net_sync = Config::getB("net_sync");
		auto net_auto = Config::getB("net_auto");
		auto new_timestamp = time_ms();

		if (not no_update) {
			constexpr ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
			ULONG size = 32 << 10, ret;
			vector<std::byte> buffer;
			do {
				buffer.resize(size);
				ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
			} while (ret == ERROR_BUFFER_OVERFLOW);
			if (ret != ERROR_SUCCESS and ret != ERROR_NO_DATA) {
				Logger::error("Net::collect() -> GetAdaptersAddresses() failed with id {}", ret);
				redraw = true;
				return empty_net;
			}
			interfaces.clear();

			for (auto* a = (ret == ERROR_SUCCESS ? reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()) : nullptr); a != nullptr; a = a->Next) {
				MIB_IF_ROW2 row{};
				row.InterfaceLuid = a->Luid;
				if (GetIfEntry2(&row) != NO_ERROR) continue;

				const string iface = Win::to_utf8(a->FriendlyName);
				interfaces.push_back(iface);
				auto& netif = net[iface];
				netif.connected = (a->OperStatus == IfOperStatusUp);
				netif.ipv4.clear();
				netif.ipv6.clear();

				//? Only the first address of each family is shown
				for (auto* u = a->FirstUnicastAddress; u != nullptr; u = u->Next) {
					const auto* addr = u->Address.lpSockaddr;
					char ip[INET6_ADDRSTRLEN];
					if (addr->sa_family == AF_INET and netif.ipv4.empty()) {
						if (inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(addr)->sin_addr, ip, sizeof(ip)) != nullptr) netif.ipv4 = ip;
					}
					else if (addr->sa_family == AF_INET6 and netif.ipv6.empty()) {
						if (inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(addr)->sin6_addr, ip, sizeof(ip)) != nullptr) netif.ipv6 = ip;
					}
				}

				//? Device address if no ip was found
				if (netif.ipv4.empty() and netif.ipv6.empty()) {
					for (ULONG i = 0; i < a->PhysicalAddressLength; i++)
						netif.ipv4 += fmt::format("{}{:02x}", i > 0 ? ":" : "", a->PhysicalAddress[i]);
				}

				for (const string dir : {"download", "upload"}) {
					auto& saved_stat = netif.stat.at(dir);
					auto& bandwidth = netif.bandwidth.at(dir);
					const uint64_t val = (dir == "download" ? row.InOctets : row.OutOctets);

					//? Update speed, total and top values
					if (val < saved_stat.last) {
						saved_stat.rollover += saved_stat.last;
						saved_stat.last = 0;
					}
					if (cmp_greater((unsigned long long)saved_stat.rollover + (unsigned long long)val, numeric_limits<uint64_t>::max())) {
						saved_stat.rollover = 0;
						saved_stat.last = 0;
					}
					saved_stat.speed = round((double)(val - saved_stat.last) / ((double)(new_timestamp - timestamp) / 1000));
					if (saved_stat.speed > saved_stat.top) saved_stat.top = saved_stat.speed;
					if (saved_stat.offset > val + saved_stat.rollover) saved_stat.offset = 0;
					saved_stat.total = (val + saved_stat.rollover) - saved_stat.offset;
					saved_stat.last = val;

					//? Add values to graph
					bandwidth.push_back(saved_stat.speed);
					while (cmp_greater(bandwidth.size(), width * 2)) bandwidth.pop_front();

					//? Set counters for auto scaling
					if (net_auto and selected_iface == iface) {
						if (net_sync and saved_stat.speed < netif.stat.at(dir == "download" ? "upload" : "download").speed) continue;
						if (saved_stat.speed > graph_max[dir]) {
							++max_count[dir][0];
							if (max_count[dir][1] > 0) --max_count[dir][1];
						}
						else if (graph_max[dir] > 10 << 10 and saved_stat.speed < graph_max[dir] / 10) {
							++max_count[dir][1];
							if (max_count[dir][0] > 0) --max_count[dir][0];
						}

					}
				}
			}

			//? Clean up net map if needed
			if (net.size() > interfaces.size()) {
				for (auto it = net.begin(); it != net.end();) {
					if (not v_contains(interfaces, it->first))
						it = net.erase(it);
					else
						it++;
				}
			}

			timestamp = new_timestamp;
		}

		//? Return empty net_info struct if no interfaces was found
		if (net.empty())
			return empty_net;

		//? Find an interface to display if selected isn't set or valid
		if (selected_iface.empty() or not v_contains(interfaces, selected_iface)) {
			max_count["download"][0] = max_count["download"][1] = max_count["upload"][0] = max_count["upload"][1] = 0;
			redraw = true;
			if (net_auto) rescale = true;
			if (not config_iface.empty() and v_contains(interfaces, config_iface)) selected_iface = config_iface;
			else {
				//? Sort interfaces by total upload + download bytes
				auto sorted_interfaces = interfaces;
				rng::sort(sorted_interfaces, [&](const auto& a, const auto& b){
					return 	cmp_greater(net.at(a).stat["download"].total + net.at(a).stat["upload"].total,
										net.at(b).stat["download"].total + net.at(b).stat["upload"].total);
				});
				selected_iface.clear();
				//? Try to set to a connected interface
				for (const auto& iface : sorted_interfaces) {
					if (net.at(iface).connected) {
						selected_iface = iface;
						break;
					}
				}
				//? If no interface is connected set to first available
				if (selected_iface.empty() and not sorted_interfaces.empty()) selected_iface = sorted_interfaces.at(0);
				else if (sorted_interfaces.empty()) return empty_net;

			}
		}

		//? Calculate max scale for graphs if needed
		if (net_auto) {
			bool sync = false;
			for (const auto& dir: {"download", "upload"}) {
				for (const auto& sel : {0, 1}) {
					if (rescale or max_count[dir][sel] >= 5) {
						const long long avg_speed = (net[selected_iface].bandwidth[dir].size() > 5
							? std::accumulate(net.at(selected_iface).bandwidth.at(dir).rbegin(), net.at(selected_iface).bandwidth.at(dir).rbegin() + 5, 0ll) / 5
							: net[selected_iface].stat[dir].speed);
						graph_max[dir] = max(uint64_t(avg_speed * (sel == 0 ? 1.3 : 3.0)), (uint64_t)10 << 10);
						max_count[dir][0] = max_count[dir][1] = 0;
						redraw = true;
						if (net_sync) sync = true;
						break;
					}
				}
				//? Sync download/upload graphs if enabled
				if (sync) {
					const auto other = (string(dir) == "upload" ? "download" : "upload");
					graph_max[other] = graph_max[dir];
					max_count[other][0] = max_count[other][1] = 0;
					break;
				}
			}
		}

		rescale = false;
		return net.at(selected_iface);
	}
}

namespace Proc {
	vector<proc_info> current_procs;
	string current_sort;
	string current_filter;
	bool current_rev{};
	bool is_tree_mode;

	int collapse = -1, expand = -1, toggle_children = -1, collapse_all = -1;
	atomic<int> numpids{};
	int filter_found{};

	detail_container detailed;
	static std::unordered_set<size_t> dead_procs;

	namespace {
		//? SystemProcessInformation layout, stable since Windows Vista but only partly documented in winternl.h
		struct thread_info {
			LARGE_INTEGER kernel_time, user_time, create_time;
			ULONG wait_time;
			PVOID start_address;
			HANDLE pid, tid;
			LONG priority, base_priority;
			ULONG context_switches, state, wait_reason;
		};
		struct process_info {
			ULONG next_offset, thread_count;
			LARGE_INTEGER private_working_set;
			ULONG hard_faults, max_threads;
			ULONGLONG cycles;
			LARGE_INTEGER create_time, user_time, kernel_time;
			UNICODE_STRING name;
			LONG base_priority;
			HANDLE pid, ppid;
			ULONG handle_count, session_id;
			ULONG_PTR key;
			SIZE_T peak_virtual, virtual_size;
			ULONG page_faults;
			SIZE_T peak_working_set, working_set, quota_peak_paged, quota_paged, quota_peak_nonpaged, quota_nonpaged, pagefile, peak_pagefile, private_pages;
			LARGE_INTEGER read_count, write_count, other_count, read_bytes, write_bytes, other_bytes;
			thread_info threads[1];
		};
		static_assert(sizeof(void*) != 8 or (offsetof(process_info, threads) == 256 and sizeof(thread_info) == 80));

		//* Get information about all processes in one call, works without elevation
		const vector<std::byte>& snapshot() {
			static vector<std::byte> buffer(1 << 20);
			for (;;) {
				ULONG size{};
				const auto status = NtQuerySystemInformation(SystemProcessInformation, buffer.data(), static_cast<ULONG>(buffer.size()), &size);
				if (status >= 0) return buffer;
				if (status != static_cast<NTSTATUS>(0xC0000004)) throw std::runtime_error(fmt::format("Failed to get process list: {:#x}", static_cast<uint32_t>(status)));
				buffer.resize(max<size_t>(size, buffer.size()) + (64 << 10));
			}
		}

		//* Scheduler state of the threads as a linux like process state
		char get_state(const process_info& p) {
			if (p.thread_count == 0) return 'Z';
			bool suspended = true;
			for (ULONG i = 0; i < p.thread_count; i++) {
				const auto& t = p.threads[i];
				//? Ready, Running, Standby, DeferredReady
				if (t.state == 1 or t.state == 2 or t.state == 3 or t.state == 7) return 'R';
				//? Waiting because of Suspended or WrSuspended
				if (t.state != 5 or (t.wait_reason != 5 and t.wait_reason != 12)) suspended = false;
			}
			return suspended ? 'T' : 'S';
		}

		int priority_to_nice(LONG base) {
			return base <= 4 ? 19 : base <= 6 ? 10 : base <= 9 ? 0 : base <= 12 ? -7 : base <= 15 ? -14 : -20;
		}

		string get_cmdline(HANDLE process) {
			//? ProcessCommandLineInformation, doesn't need to read the memory of the process
			ULONG size{};
			NtQueryInformationProcess(process, static_cast<PROCESSINFOCLASS>(60), nullptr, 0, &size);
			if (size >= sizeof(UNICODE_STRING)) {
				vector<std::byte> buffer(size);
				if (NtQueryInformationProcess(process, static_cast<PROCESSINFOCLASS>(60), buffer.data(), size, &size) >= 0) {
					const auto* str = reinterpret_cast<UNICODE_STRING*>(buffer.data());
					if (str->Length > 0) {
						string cmd = Win::to_utf8({str->Buffer, min<size_t>(str->Length / sizeof(wchar_t), 1000)});
						while (cmd.ends_with(' ')) cmd.pop_back();
						return cmd;
					}
				}
			}
			wchar_t path[1024];
			DWORD len = 1024;
			return QueryFullProcessImageNameW(process, 0, path, &len) ? Win::to_utf8({path, len}) : "";
		}

		string get_user(HANDLE process) {
			static std::unordered_map<string, string> sid_user;
			HANDLE raw{};
			if (not OpenProcessToken(process, TOKEN_QUERY, &raw)) return "";
			const Handle token(raw);
			alignas(TOKEN_USER) std::byte buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
			DWORD size{};
			if (not GetTokenInformation(token.get(), TokenUser, buffer, sizeof(buffer), &size)) return "";
			const auto sid = reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid;
			const string key(static_cast<const char*>(sid), GetLengthSid(sid));
			if (const auto it = sid_user.find(key); it != sid_user.end()) return it->second;

			wchar_t name[256], domain[256];
			DWORD name_len = 256, domain_len = 256;
			SID_NAME_USE use;
			return sid_user[key] = LookupAccountSidW(nullptr, sid, name, &name_len, domain, &domain_len, &use) ? Win::to_utf8(name) : "";
		}

		uint64_t detailed_read{}, detailed_write{};
	}

	//* Get detailed info for selected process
	static void _collect_details(const size_t pid, vector<proc_info>& procs) {
		if (pid != detailed.last_pid) {
			detailed = {};
			detailed.last_pid = pid;
		}

		//? Copy proc_info for process from proc vector
		auto p_info = rng::find(procs, pid, &proc_info::pid);
		if (p_info == procs.end()) return;
		detailed.entry = *p_info;

		//? Update cpu percent deque for process cpu graph
		if (not Config::getB("proc_per_core")) detailed.entry.cpu_p *= Shared::coreCount;
		push_limited(detailed.cpu_percent, clamp((long long)round(detailed.entry.cpu_p), 0ll, 100ll), width);

		//? Process runtime
		if (detailed.entry.state != 'X') detailed.elapsed = sec_to_dhms((file_time() - detailed.entry.cpu_s) / 10'000'000);
		else detailed.elapsed = sec_to_dhms(detailed.entry.death_time);
		if (detailed.elapsed.size() > 8) detailed.elapsed.resize(detailed.elapsed.size() - 3);

		//? Get parent process name
		if (detailed.parent.empty()) {
			auto p_entry = rng::find(procs, detailed.entry.ppid, &proc_info::pid);
			if (p_entry != procs.end()) detailed.parent = p_entry->name;
		}

		//? Expand process status from single char to explanative string
		detailed.status = (proc_states.contains(detailed.entry.state)) ? proc_states.at(detailed.entry.state) : "Unknown";

		detailed.mem_bytes.push_back(detailed.entry.mem);
		detailed.memory = floating_humanizer(detailed.entry.mem);
		if (detailed.first_mem == -1 or detailed.first_mem < detailed.mem_bytes.back() / 2 or detailed.first_mem > detailed.mem_bytes.back() * 4) {
			detailed.first_mem = min((uint64_t)detailed.mem_bytes.back() * 2, Mem::get_totalMem());
			redraw = true;
		}
		while (cmp_greater(detailed.mem_bytes.size(), width)) detailed.mem_bytes.pop_front();

		detailed.io_read = floating_humanizer(detailed_read);
		detailed.io_write = floating_humanizer(detailed_write);
	}

	//* Collects and sorts process information
	static auto collect_procs(bool no_update, const bool services) -> vector<proc_info>& {
		if (Runner::stopping) return current_procs;
		const auto& sorting = Config::getS("proc_sorting");
		auto reverse = Config::getB("proc_reversed");
		const auto& filter = Config::getS("proc_filter");
		auto per_core = Config::getB("proc_per_core");
		auto should_filter_kernel = Config::getB("proc_filter_kernel");
		auto tree = Config::getB("proc_tree");
		auto show_detailed = Config::getB("show_detailed") and not services;
		const auto pause_proc_list = Config::getB("pause_proc_list");
		//? Only IO is needed for the process of a service
		const size_t detailed_pid = services ? detailed.entry.ppid : Config::getI("detailed_pid");
		bool should_filter = current_filter != filter;
		if (should_filter) current_filter = filter;
		bool sorted_change = (sorting != current_sort or reverse != current_rev or should_filter);
		bool tree_mode_change = tree != is_tree_mode;
		if (sorted_change) {
			current_sort = sorting;
			current_rev = reverse;
		}
		if (tree_mode_change) is_tree_mode = tree;

		static std::unordered_set<size_t> found;

		const int cmult = (per_core) ? Shared::coreCount : 1;
		bool got_detailed = false;

		//* Use pids from last update if only changing filter, sorting or tree options
		if (no_update and not current_procs.empty()) {
			if (show_detailed and detailed_pid != detailed.last_pid) _collect_details(detailed_pid, current_procs);
		}
		//* ---------------------------------------------Collection start----------------------------------------------
		else {
			should_filter = true;
			found.clear();

			static uint64_t old_time{};
			const auto& buffer = snapshot();
			const uint64_t now = Win::uptime_micros() * 10;
			const uint64_t cputimes = max<uint64_t>(1, (now - old_time) * Shared::coreCount);
			old_time = now;
			const uint64_t wall_time = file_time();
			const uint64_t boot_time = wall_time - GetTickCount64() * 10'000;

			//? Pids are reused quickly on Windows, a parent created after its child is some other process
			std::unordered_map<size_t, uint64_t> created;
			auto each_process = [&](auto&& func) {
				for (size_t offset = 0;;) {
					const auto& p = *reinterpret_cast<const process_info*>(buffer.data() + offset);
					if (p.pid != nullptr) func(p);
					if (p.next_offset == 0) break;
					offset += p.next_offset;
				}
			};
			each_process([&](const process_info& p) { created[reinterpret_cast<size_t>(p.pid)] = p.create_time.QuadPart; });

			each_process([&](const process_info& p) {
				const auto pid = reinterpret_cast<size_t>(p.pid);
				const auto ppid = reinterpret_cast<size_t>(p.ppid);
				const string name = p.name.Buffer != nullptr ? Win::to_utf8({p.name.Buffer, p.name.Length / sizeof(wchar_t)}) : pid == 4 ? "System" : "";

				//? "System" and its pseudo processes like "Registry" and "Memory Compression"
				if (should_filter_kernel and (pid == 4 or (ppid == 4 and not name.contains('.')))) return;

				const uint64_t cpu_s = p.create_time.QuadPart > 0 ? p.create_time.QuadPart : boot_time;
				const uint64_t cpu_t = p.kernel_time.QuadPart + p.user_time.QuadPart;

				auto find_old = rng::find(current_procs, pid, &proc_info::pid);
				bool no_cache{};
				//? Only add new processes if not paused
				if (find_old == current_procs.end()) {
					if (pause_proc_list) return;
					current_procs.push_back({pid});
					find_old = current_procs.end() - 1;
					no_cache = true;
				}
				//? Same pid but different process
				else if (p.create_time.QuadPart > 0 and find_old->cpu_s != cpu_s) {
					if (pause_proc_list) return;
					*find_old = {pid};
					no_cache = true;
				}
				else if (dead_procs.contains(pid)) return;
				found.insert(pid);

				auto& new_proc = *find_old;

				//? Get program name, command and username
				if (no_cache) {
					new_proc.name = name;
					new_proc.cpu_s = cpu_s;
					new_proc.cpu_t = cpu_t;
					if (const auto parent = created.find(ppid); ppid != pid and parent != created.end() and parent->second <= cpu_s) new_proc.ppid = ppid;
					if (const Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid))); process != nullptr) {
						new_proc.cmd = get_cmdline(process.get());
						new_proc.user = get_user(process.get());
					}
					//? Token is only readable for own processes if not elevated, parent usually runs as the same user
					if (new_proc.user.empty()) {
						const auto parent = rng::find(current_procs, new_proc.ppid, &proc_info::pid);
						new_proc.user = (parent != current_procs.end() and not parent->user.empty() ? parent->user : "SYSTEM");
					}
				}

				new_proc.state = get_state(p);
				new_proc.threads = p.thread_count;
				new_proc.p_nice = priority_to_nice(p.base_priority);
				new_proc.mem = p.private_working_set.QuadPart > 0 ? p.private_working_set.QuadPart : p.working_set;

				//? Process cpu usage since last update
				new_proc.cpu_p = clamp(round(cmult * 1000.0 * (cpu_t - min(cpu_t, new_proc.cpu_t)) / cputimes) / 10.0, 0.0, 100.0 * Shared::coreCount);

				//? Process cumulative cpu usage since process start
				new_proc.cpu_c = (double)cpu_t / max<double>(1.0, (double)wall_time - cpu_s);

				//? Update cached value with latest cpu times
				new_proc.cpu_t = cpu_t;

				if (pid == detailed_pid) {
					got_detailed = true;
					detailed_read = p.read_bytes.QuadPart;
					detailed_write = p.write_bytes.QuadPart;
				}
			});

			//? Clear dead processes from current_procs if not paused
			if (not pause_proc_list) {
				std::erase_if(current_procs, [&](const auto& element) { return not found.contains(element.pid); });
				dead_procs.clear();
			}
			//? Set correct state of dead processes if paused
			else {
				const bool keep_dead_proc_usage = Config::getB("keep_dead_proc_usage");
				for (auto& r : current_procs) {
					if (found.contains(r.pid)) continue;
					if (r.state != 'X') r.death_time = (wall_time - r.cpu_s) / 10'000'000;
					r.state = 'X';
					dead_procs.emplace(r.pid);
					//? Reset cpu usage for dead processes if paused and option is set
					if (!keep_dead_proc_usage) {
						r.cpu_p = 0.0;
						r.mem = 0;
					}
				}
			}

			//? Update the details info box for process if active
			if (show_detailed and got_detailed) {
				_collect_details(detailed_pid, current_procs);
			}
			else if (show_detailed and not got_detailed and detailed.status != "Dead") {
				detailed.status = "Dead";
				redraw = true;
			}
		}
		//* ---------------------------------------------Collection done-----------------------------------------------

		//* Match filter if defined
		if (should_filter) {
			filter_found = 0;
			for (auto& p : current_procs) {
				if (not tree and not filter.empty()) {
					if (!matches_filter(p, filter)) {
						p.filtered = true;
						filter_found++;
					} else {
						p.filtered = false;
					}
				} else {
					p.filtered = false;
				}
			}
		}

		//* Sort processes
		if ((sorted_change or tree_mode_change) or (not no_update and not pause_proc_list)) {
			proc_sorter(current_procs, sorting, reverse, tree);
		}

		//* Generate tree view if enabled
		if (tree and (not no_update or should_filter or sorted_change)) {
			bool locate_selection = false;

			if (toggle_children != -1) {
				auto collapser = rng::find(current_procs, toggle_children, &proc_info::pid);
				if (collapser != current_procs.end()){
					for (auto& p : current_procs) {
						if (p.ppid == collapser->pid) {
							auto child = rng::find(current_procs, p.pid, &proc_info::pid);
							if (child != current_procs.end()){
								child->collapsed = not child->collapsed;
							}
						}
					}
					if (Config::ints.at("proc_selected") > 0) locate_selection = true;
				}
				toggle_children = -1;
			}

			if (auto find_pid = (collapse != -1 ? collapse : expand); find_pid != -1) {
				auto collapser = rng::find(current_procs, find_pid, &proc_info::pid);
				if (collapser != current_procs.end()) {
					if (collapse == expand) {
						collapser->collapsed = not collapser->collapsed;
					}
					else if (collapse > -1) {
						collapser->collapsed = true;
					}
					else if (expand > -1) {
						collapser->collapsed = false;
					}
					if (Config::ints.at("proc_selected") > 0) locate_selection = true;
				}
				collapse = expand = -1;
			}

			if (collapse_all != -1) {
				toggle_tree_collapse(current_procs);
				collapse_all = -1;
				if (Config::ints.at("proc_selected") > 0) locate_selection = true;
			}

			if (should_filter or not filter.empty()) filter_found = 0;

			vector<tree_proc> tree_procs;
			tree_procs.reserve(current_procs.size());

			if (!pause_proc_list) {
				for (auto& p : current_procs) {
					if (not found.contains(p.ppid)) p.ppid = 0;
				}
			}

			//? Stable sort to retain selected sorting among processes with the same parent
			rng::stable_sort(current_procs, rng::less{}, & proc_info::ppid);

			//? Auto-collapse processes with many children when entering tree mode
			_auto_collapse_oversized(current_procs, tree_mode_change);

			//? Start recursive iteration over processes with the lowest shared parent pids
			for (auto& p : rng::equal_range(current_procs, current_procs.at(0).ppid, rng::less{}, &proc_info::ppid)) {
				_tree_gen(p, current_procs, tree_procs, 0, false, filter, false, no_update, should_filter);
			}

			//? Recursive sort over tree structure to account for collapsed processes in the tree
			int index = 0;
			tree_sort(tree_procs, sorting, reverse, (pause_proc_list and not (sorted_change or tree_mode_change)), index, current_procs.size());

			//? Recursive construction of ASCII tree prefixes.
			for (auto t = tree_procs.begin(); t != tree_procs.end(); ++t) {
				_collect_prefixes(*t, t == tree_procs.end() - 1);
			}

			//? Final sort based on tree index
			rng::stable_sort(current_procs, rng::less {}, &proc_info::tree_index);

			//? Move current selection/view to the selected process when collapsing/expanding in the tree
			if (locate_selection) {
				int loc = rng::find(current_procs, Proc::selected_pid, &proc_info::pid)->tree_index;
				if (Config::ints.at("proc_start") >= loc or Config::ints.at("proc_start") <= loc - Proc::select_max)
					Config::ints.at("proc_start") = max(0, loc - 1);
				Config::ints.at("proc_selected") = loc - Config::ints.at("proc_start") + 1;
			}
		}

		if (not services) numpids = (int)current_procs.size() - filter_found;

		return current_procs;
	}

	static auto collect_services(bool no_update, const vector<proc_info>& procs) -> vector<proc_info>& {
		static vector<proc_info>* services{};
		static string old_sorting;
		static bool old_reverse{};
		const auto& sorting = Config::getS("services_sorting");
		const auto& filter = Config::getS("proc_filter");
		const bool reverse = Config::getB("proc_reversed");
		const size_t detailed_pid = Config::getI("detailed_pid");

		const bool collected = services == nullptr or (not no_update and not Config::getB("pause_proc_list"));
		if (collected) services = &Services::collect(procs);

		if (Config::getB("show_detailed") and (collected or detailed_pid != detailed.last_pid)) {
			_collect_details(detailed_pid, *services);
			const auto config = Services::get_config(detailed.entry.name);
			detailed.entry.cmd = config.description;
			detailed.entry.user = config.owner;
			detailed.parent = config.start;
			if (const auto it = rng::find(*services, detailed_pid, &proc_info::pid); it != services->end()) detailed.status = it->user;
			if (detailed.entry.ppid == 0) detailed.elapsed = detailed.io_read = detailed.io_write = "";
		}

		int filtered = 0;
		for (auto& service : *services) filtered += service.filtered = not filter.empty() and not matches_filter(service, filter);

		if (collected or sorting != old_sorting or reverse != old_reverse) {
			old_sorting = sorting;
			old_reverse = reverse;
			proc_sorter(*services, sorting == "service" ? "program" : sorting == "caption" ? "arguments" : sorting == "status" ? "user" : sorting, reverse);
		}

		numpids = (int)services->size() - filtered;
		return *services;
	}

	auto collect(bool no_update) -> vector<proc_info>& {
		const bool services = Config::getB("proc_services");
		auto& procs = collect_procs(no_update, services);
		return services and not Runner::stopping ? collect_services(no_update, procs) : procs;
	}
}

namespace Shared {
	long coreCount, page_size, clk_tck;

	void init() {
		//? No "insert disk" dialogs for empty drives
		SetErrorMode(SEM_FAILCRITICALERRORS);
		enable_debug_privilege();

		SYSTEM_INFO info;
		GetSystemInfo(&info);
		page_size = info.dwPageSize;
		clk_tck = 10'000'000;
		coreCount = max<long>(1, GetActiveProcessorCount(ALL_PROCESSOR_GROUPS));

		//? Init for namespace Cpu
		Cpu::current_cpu.core_percent.resize(coreCount);
		Cpu::current_cpu.temp.resize(coreCount + 1);
		Cpu::core_old_totals.resize(coreCount);
		Cpu::core_old_idles.resize(coreCount);
		Cpu::init_counters();
		Cpu::collect();
		Global::resized = false;
		for (const auto& [field, vec] : Cpu::current_cpu.cpu_percent) {
			if (not vec.empty() and not v_contains(Cpu::available_fields, field)) Cpu::available_fields.push_back(field);
		}
		Cpu::cpuName = Cpu::get_cpuName();
		Cpu::core_mapping = Cpu::get_core_mapping();

	#ifdef GPU_SUPPORT
		Gpu::init();
		if (not Gpu::gpus.empty()) {
			for (const auto& [key, _] : Gpu::gpus[0].gpu_percent) Cpu::available_fields.push_back(key);
			for (const auto& [key, _] : Gpu::shared_gpu_percent) Cpu::available_fields.push_back(key);
		}
	#endif

		//? Init for namespace Mem
		Mem::collect();
	}
}

namespace Proc {
	bool set_priority(pid_t pid, int priority) {
		const Handle process(OpenProcess(PROCESS_SET_INFORMATION, FALSE, static_cast<DWORD>(pid)));
		return process != nullptr and SetPriorityClass(process.get(), Win::nice_to_class(priority));
	}
}

namespace Tools {
	double system_uptime() {
		return GetTickCount64() / 1000.0;
	}
}

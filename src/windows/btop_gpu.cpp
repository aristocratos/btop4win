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

#ifdef GPU_SUPPORT

#include <cmath>
#include <map>
#include <thread>

#include "../btop_config.hpp"
#include "../btop_shared.hpp"
#include "../btop_tools.hpp"

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#undef ERROR
#include <winternl.h>
#include <d3dkmthk.h>
#include <dxgi.h>
#include <wrl/client.h>
#include "pdh_util.hpp"
#include "btop_gpu.hpp"
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "gdi32.lib")

using std::array, std::clamp, std::cmp_greater, std::max, std::round;
using namespace Tools;

namespace {
	using join_thread = std::jthread;

	//? Lets the NVML code below stay identical to upstream
	void* dlsym(void* handle, const char* name) { return reinterpret_cast<void*>(GetProcAddress(static_cast<HMODULE>(handle), name)); }
	void dlclose(void* handle) { FreeLibrary(static_cast<HMODULE>(handle)); }
}

namespace Gpu {
	vector<gpu_info> gpus;
	//? NVIDIA data collection
	namespace Nvml {
		//? NVML defines, structs & typedefs
		#define NVML_DEVICE_NAME_BUFFER_SIZE        64
		#define NVML_SUCCESS                         0
		#define NVML_TEMPERATURE_THRESHOLD_SHUTDOWN  0
		#define NVML_CLOCK_GRAPHICS                  0
		#define NVML_CLOCK_MEM                       2
		#define NVML_TEMPERATURE_GPU                 0
		#define NVML_PCIE_UTIL_TX_BYTES              0
		#define NVML_PCIE_UTIL_RX_BYTES              1

		typedef void* nvmlDevice_t; // we won't be accessing any of the underlying struct's properties, so this is fine
		typedef int nvmlReturn_t, // enums are basically ints
					nvmlTemperatureThresholds_t,
					nvmlClockType_t,
					nvmlPstates_t,
					nvmlTemperatureSensors_t,
					nvmlPcieUtilCounter_t;

		struct nvmlUtilization_t {unsigned int gpu, memory;};
		struct nvmlMemory_t {unsigned long long total, free, used;};

		//? Function pointers
		const char* (*nvmlErrorString)(nvmlReturn_t);
		nvmlReturn_t (*nvmlInit)();
		nvmlReturn_t (*nvmlShutdown)();
		nvmlReturn_t (*nvmlDeviceGetCount)(unsigned int*);
		nvmlReturn_t (*nvmlDeviceGetHandleByIndex)(unsigned int, nvmlDevice_t*);
		nvmlReturn_t (*nvmlDeviceGetName)(nvmlDevice_t, char*, unsigned int);
		nvmlReturn_t (*nvmlDeviceGetPowerManagementLimit)(nvmlDevice_t, unsigned int*);
		nvmlReturn_t (*nvmlDeviceGetTemperatureThreshold)(nvmlDevice_t, nvmlTemperatureThresholds_t, unsigned int*);
		nvmlReturn_t (*nvmlDeviceGetUtilizationRates)(nvmlDevice_t, nvmlUtilization_t*);
		nvmlReturn_t (*nvmlDeviceGetClockInfo)(nvmlDevice_t, nvmlClockType_t, unsigned int*);
		nvmlReturn_t (*nvmlDeviceGetPowerUsage)(nvmlDevice_t, unsigned int*);
		nvmlReturn_t (*nvmlDeviceGetPowerState)(nvmlDevice_t, nvmlPstates_t*);
		nvmlReturn_t (*nvmlDeviceGetTemperature)(nvmlDevice_t, nvmlTemperatureSensors_t, unsigned int*);
		nvmlReturn_t (*nvmlDeviceGetMemoryInfo)(nvmlDevice_t, nvmlMemory_t*);
		nvmlReturn_t (*nvmlDeviceGetPcieThroughput)(nvmlDevice_t, nvmlPcieUtilCounter_t, unsigned int*);
		nvmlReturn_t (*nvmlDeviceGetEncoderUtilization)(nvmlDevice_t, unsigned int*, unsigned int*);
		nvmlReturn_t (*nvmlDeviceGetDecoderUtilization)(nvmlDevice_t, unsigned int*, unsigned int*);

		//? Data
		void* nvml_dl_handle;
		bool initialized = false;
		bool init();
		bool shutdown();
		template <bool is_init> bool collect(gpu_info* gpus_slice);
		vector<nvmlDevice_t> devices;
		unsigned int device_count = 0;
	}

	//? ROCm SMI and amdgpu sysfs are Linux only, AMD is handled by Dxgi below
	namespace Rsmi { bool shutdown() { return false; } }
	namespace Asysfs { bool shutdown() { return false; } }

    //? NVIDIA
    namespace Nvml {
		bool init() {
			if (initialized) return false;

			//? Dynamic loading & linking
			nvml_dl_handle = LoadLibraryExW(L"nvml.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
			//? Location used by older drivers
			if (!nvml_dl_handle) nvml_dl_handle = LoadLibraryW(L"C:\\Program Files\\NVIDIA Corporation\\NVSMI\\nvml.dll");
			if (!nvml_dl_handle) {
				Logger::info("Failed to load nvml.dll, NVIDIA GPUs will only have basic information");
				return false;
			}

			auto load_nvml_sym = [&](const char sym_name[]) {
				auto sym = dlsym(nvml_dl_handle, sym_name);
				if (sym == nullptr) {
					Logger::error("NVML: Couldn't find function {}", sym_name);
					return (void*)nullptr;
				} else return sym;
			};

            #define LOAD_SYM(NAME)  if ((NAME = (decltype(NAME))load_nvml_sym(#NAME)) == nullptr) return false

		    LOAD_SYM(nvmlErrorString);
		    LOAD_SYM(nvmlInit);
		    LOAD_SYM(nvmlShutdown);
		    LOAD_SYM(nvmlDeviceGetCount);
		    LOAD_SYM(nvmlDeviceGetHandleByIndex);
		    LOAD_SYM(nvmlDeviceGetName);
		    LOAD_SYM(nvmlDeviceGetPowerManagementLimit);
		    LOAD_SYM(nvmlDeviceGetTemperatureThreshold);
		    LOAD_SYM(nvmlDeviceGetUtilizationRates);
		    LOAD_SYM(nvmlDeviceGetClockInfo);
		    LOAD_SYM(nvmlDeviceGetPowerUsage);
		    LOAD_SYM(nvmlDeviceGetPowerState);
		    LOAD_SYM(nvmlDeviceGetTemperature);
		    LOAD_SYM(nvmlDeviceGetMemoryInfo);
		    LOAD_SYM(nvmlDeviceGetPcieThroughput);
			LOAD_SYM(nvmlDeviceGetEncoderUtilization);
			LOAD_SYM(nvmlDeviceGetDecoderUtilization);

            #undef LOAD_SYM

			//? Function calls
			nvmlReturn_t result = nvmlInit();
    		if (result != NVML_SUCCESS) {
    			Logger::debug("Failed to initialize NVML, NVIDIA GPUs will not be detected: {}", nvmlErrorString(result));
    			return false;
    		}

			//? Device count
			result = nvmlDeviceGetCount(&device_count);
    		if (result != NVML_SUCCESS) {
    			Logger::warning("NVML: Failed to get device count: {}", nvmlErrorString(result));
    			return false;
    		}

			if (device_count > 0) {
				devices.resize(device_count);
				gpus.resize(device_count);
				gpu_names.resize(device_count);

				initialized = true;

				//? Check supported functions & get maximums
				Nvml::collect<1>(gpus.data());

				return true;
			} else {initialized = true; shutdown(); return false;}
		}

		bool shutdown() {
			if (!initialized) return false;
			nvmlReturn_t result = nvmlShutdown();
			if (NVML_SUCCESS == result) {
				initialized = false;
				dlclose(nvml_dl_handle);
			} else Logger::warning("Failed to shutdown NVML: {}", nvmlErrorString(result));

			return !initialized;
		}

		template <bool is_init> // collect<1> is called in Nvml::init(), and populates gpus.supported_functions
		bool collect(gpu_info* gpus_slice) { // raw pointer to vector data, size == device_count
			if (!initialized) return false;

			nvmlReturn_t result;
			join_thread pcie_tx_thread;
			join_thread pcie_rx_thread;
			// DebugTimer nvTotalTimer("Nvidia Total");
			for (unsigned int i = 0; i < device_count; ++i) {
				if constexpr(is_init) {
					//? Device Handle
    				result = nvmlDeviceGetHandleByIndex(i, devices.data() + i);
        			if (result != NVML_SUCCESS) {
    					Logger::warning("NVML: Failed to get device handle: {}", nvmlErrorString(result));
						gpus[i].supported_functions = {false, false, false, false, false, false, false, false, false, false};
    					continue;
        			}

					//? Device name
					char name[NVML_DEVICE_NAME_BUFFER_SIZE];
    				result = nvmlDeviceGetName(devices[i], name, NVML_DEVICE_NAME_BUFFER_SIZE);
        			if (result != NVML_SUCCESS)
    					Logger::warning("NVML: Failed to get device name: {}", nvmlErrorString(result));
        			else {
        				gpu_names[i] = string(name);
        				for (const auto& brand : {"NVIDIA", "Nvidia", "(R)", "(TM)"}) {
							gpu_names[i] = s_replace(gpu_names[i], brand, "");
						}
						gpu_names[i] = trim(gpu_names[i]);
        			}

    				//? Power usage
    				unsigned int max_power;
    				result = nvmlDeviceGetPowerManagementLimit(devices[i], &max_power);
    				if (result != NVML_SUCCESS)
						Logger::warning("NVML: Failed to get maximum GPU power draw, defaulting to 225W: {}", nvmlErrorString(result));
					else {
						gpus[i].pwr_max_usage = max_power; // RSMI reports power in microWatts
						gpu_pwr_total_max += max_power;
					}

					//? Get temp_max
					unsigned int temp_max;
    				result = nvmlDeviceGetTemperatureThreshold(devices[i], NVML_TEMPERATURE_THRESHOLD_SHUTDOWN, &temp_max);
        			if (result != NVML_SUCCESS)
    					Logger::warning("NVML: Failed to get maximum GPU temperature, defaulting to 110°C: {}", nvmlErrorString(result));
    				else gpus[i].temp_max = (long long)temp_max;
				}

				//? PCIe link speeds, the data collection takes >=20ms each call so they run on separate threads
				if (gpus_slice[i].supported_functions.pcie_txrx and (Config::getB("nvml_measure_pcie_speeds") or is_init)) {
					pcie_tx_thread = join_thread([gpus_slice, i]() {
						unsigned int tx;
						nvmlReturn_t result = nvmlDeviceGetPcieThroughput(devices[i], NVML_PCIE_UTIL_TX_BYTES, &tx);
    					if (result != NVML_SUCCESS) {
							Logger::warning("NVML: Failed to get PCIe TX throughput: {}", nvmlErrorString(result));
							if constexpr(is_init) gpus_slice[i].supported_functions.pcie_txrx = false;
						} else gpus_slice[i].pcie_tx = (long long)tx;
					});

					pcie_rx_thread = join_thread([gpus_slice, i]() {
						unsigned int rx;
						nvmlReturn_t result = nvmlDeviceGetPcieThroughput(devices[i], NVML_PCIE_UTIL_RX_BYTES, &rx);
    					if (result != NVML_SUCCESS) {
							Logger::warning("NVML: Failed to get PCIe RX throughput: {}", nvmlErrorString(result));
						} else gpus_slice[i].pcie_rx = (long long)rx;
					});
				} else {
					gpus_slice[i].pcie_tx = -1;
					gpus_slice[i].pcie_rx = -1;
				}

				// DebugTimer nvTimer("Nv utilization");
				//? GPU & memory utilization
				if (gpus_slice[i].supported_functions.gpu_utilization) {
					nvmlUtilization_t utilization;
					result = nvmlDeviceGetUtilizationRates(devices[i], &utilization);
    				if (result != NVML_SUCCESS) {
						Logger::warning("NVML: Failed to get GPU utilization: {}", nvmlErrorString(result));
						if constexpr(is_init) gpus_slice[i].supported_functions.gpu_utilization = false;
						if constexpr(is_init) gpus_slice[i].supported_functions.mem_utilization = false;
    				} else {
						gpus_slice[i].gpu_percent.at("gpu-totals").push_back((long long)utilization.gpu);
						gpus_slice[i].mem_utilization_percent.push_back((long long)utilization.memory);
    				}
				}

				// nvTimer.stop_rename_reset("Nv clock");
				//? Clock speeds
				if (gpus_slice[i].supported_functions.gpu_clock) {
					unsigned int gpu_clock;
					result = nvmlDeviceGetClockInfo(devices[i], NVML_CLOCK_GRAPHICS, &gpu_clock);
    				if (result != NVML_SUCCESS) {
						Logger::warning("NVML: Failed to get GPU clock speed: {}", nvmlErrorString(result));
						if constexpr(is_init) gpus_slice[i].supported_functions.gpu_clock = false;
					} else gpus_slice[i].gpu_clock_speed = (long long)gpu_clock;
				}

				if (gpus_slice[i].supported_functions.mem_clock) {
					unsigned int mem_clock;
					result = nvmlDeviceGetClockInfo(devices[i], NVML_CLOCK_MEM, &mem_clock);
    				if (result != NVML_SUCCESS) {
						Logger::warning("NVML: Failed to get VRAM clock speed: {}", nvmlErrorString(result));
						if constexpr(is_init) gpus_slice[i].supported_functions.mem_clock = false;
					} else gpus_slice[i].mem_clock_speed = (long long)mem_clock;
				}

				// nvTimer.stop_rename_reset("Nv power");
    			//? Power usage & state
				if (gpus_slice[i].supported_functions.pwr_usage) {
    				unsigned int power;
    				result = nvmlDeviceGetPowerUsage(devices[i], &power);
    				if (result != NVML_SUCCESS) {
						Logger::warning("NVML: Failed to get GPU power usage: {}", nvmlErrorString(result));
						if constexpr(is_init) gpus_slice[i].supported_functions.pwr_usage = false;
    				} else {
    					gpus_slice[i].pwr_usage = (long long)power;
						if (gpus_slice[i].pwr_usage > gpus_slice[i].pwr_max_usage)
								gpus_slice[i].pwr_max_usage = gpus_slice[i].pwr_usage;
    					gpus_slice[i].gpu_percent.at("gpu-pwr-totals").push_back(clamp((long long)round((double)gpus_slice[i].pwr_usage * 100.0 / (double)gpus_slice[i].pwr_max_usage), 0ll, 100ll));
    				}
    			}

				if (gpus_slice[i].supported_functions.pwr_state) {
					nvmlPstates_t pState;
    				result = nvmlDeviceGetPowerState(devices[i], &pState);
    				if (result != NVML_SUCCESS) {
						Logger::warning("NVML: Failed to get GPU power state: {}", nvmlErrorString(result));
						if constexpr(is_init) gpus_slice[i].supported_functions.pwr_state = false;
    				} else gpus_slice[i].pwr_state = static_cast<int>(pState);
    			}

				// nvTimer.stop_rename_reset("Nv temp");
    			//? GPU temperature
				if (gpus_slice[i].supported_functions.temp_info) {
    				if (Config::getB("check_temp")) {
						unsigned int temp;
						nvmlReturn_t result = nvmlDeviceGetTemperature(devices[i], NVML_TEMPERATURE_GPU, &temp);
    					if (result != NVML_SUCCESS) {
							Logger::warning("NVML: Failed to get GPU temperature: {}", nvmlErrorString(result));
							if constexpr(is_init) gpus_slice[i].supported_functions.temp_info = false;
    					} else gpus_slice[i].temp.push_back((long long)temp);
					}
				}

				// nvTimer.stop_rename_reset("Nv mem");
				//? Memory info
				if (gpus_slice[i].supported_functions.mem_total) {
					nvmlMemory_t memory;
					result = nvmlDeviceGetMemoryInfo(devices[i], &memory);
    				if (result != NVML_SUCCESS) {
						Logger::warning("NVML: Failed to get VRAM info: {}", nvmlErrorString(result));
						if constexpr(is_init) gpus_slice[i].supported_functions.mem_total = false;
						if constexpr(is_init) gpus_slice[i].supported_functions.mem_used = false;
					} else {
						gpus_slice[i].mem_total = memory.total;
						gpus_slice[i].mem_used = memory.used;
						//gpu.mem_free = memory.free;

						auto used_percent = (long long)round((double)memory.used * 100.0 / (double)memory.total);
						gpus_slice[i].gpu_percent.at("gpu-vram-totals").push_back(used_percent);
					}
				}

				// nvTimer.stop_rename_reset("Nv enc");
				//? Encoder info
				if (gpus_slice[i].supported_functions.encoder_utilization) {
					unsigned int utilization;
					unsigned int samplingPeriodUs;
					result = nvmlDeviceGetEncoderUtilization(devices[i], &utilization, &samplingPeriodUs);
					if (result != NVML_SUCCESS) {
						Logger::warning("NVML: Failed to get encoder utilization: {}", nvmlErrorString(result));
						if constexpr(is_init) gpus_slice[i].supported_functions.encoder_utilization = false;
					} else gpus_slice[i].encoder_utilization = (long long)utilization;
				}

				// nvTimer.stop_rename_reset("Nv dec");
				//? Decoder info
				if (gpus_slice[i].supported_functions.decoder_utilization) {
					unsigned int utilization;
					unsigned int samplingPeriodUs;
					result = nvmlDeviceGetDecoderUtilization(devices[i], &utilization, &samplingPeriodUs);
					if (result != NVML_SUCCESS) {
						Logger::warning("NVML: Failed to get decoder utilization: {}", nvmlErrorString(result));
						if constexpr(is_init) gpus_slice[i].supported_functions.decoder_utilization = false;
					} else gpus_slice[i].decoder_utilization = (long long)utilization;
				}

    			//? TODO: Processes using GPU
    				/*unsigned int proc_info_len;
    				nvmlProcessInfo_t* proc_info = 0;
    				result = nvmlDeviceGetComputeRunningProcesses_v3(device, &proc_info_len, proc_info);
    				if (result != NVML_SUCCESS) {
						Logger::warning("NVML: Failed to get compute processes: {}", nvmlErrorString(result));
    				} else {
    					for (unsigned int i = 0; i < proc_info_len; ++i)
    						gpus_slice[i].graphics_processes.push_back({proc_info[i].pid, proc_info[i].usedGpuMemory});
    				}*/

				// nvTimer.stop_rename_reset("Nv pcie thread join");
				//? Join PCIE TX/RX threads
				if constexpr(is_init) { // there doesn't seem to be a better way to do this, but this should be fine considering it's just 2 lines
					pcie_tx_thread.join();
					pcie_rx_thread.join();
				} else if (gpus_slice[i].supported_functions.pcie_txrx and Config::getB("nvml_measure_pcie_speeds")) {
					pcie_tx_thread.join();
					pcie_rx_thread.join();
				}
    		}

			return true;
		}
    }

	//? AMD, Intel and NVIDIA without NVML, using the same sources as Task Manager
	namespace Dxgi {
		struct adapter {
			string luid; //? As in PDH instance names
			D3DKMT_HANDLE handle{};
			bool integrated{};
		};
		vector<adapter> adapters;
		PDH_HQUERY query{};
		PDH_HCOUNTER engine_counter{}, dedicated_counter{}, shared_counter{};

		template <typename T>
		bool query_adapter(D3DKMT_HANDLE handle, KMTQUERYADAPTERINFOTYPE type, T& data) {
			D3DKMT_QUERYADAPTERINFO info { .hAdapter = handle, .Type = type, .pPrivateDriverData = &data, .PrivateDriverDataSize = sizeof(data) };
			return handle != 0 and D3DKMTQueryAdapterInfo(&info) >= 0;
		}

		void collect(gpu_info* gpus_slice, bool is_init = false) {
			if (adapters.empty()) return;
			vector<std::pair<string, double>> engines, dedicated, shared;
			if (query != nullptr and PdhCollectQueryData(query) == ERROR_SUCCESS) {
				engines = pdh_array(engine_counter);
				dedicated = pdh_array(dedicated_counter);
				shared = pdh_array(shared_counter);
			}

			for (size_t i = 0; i < adapters.size(); i++) {
				const auto& adapter = adapters[i];
				auto& gpu = gpus_slice[i];
				auto& supported = gpu.supported_functions;

				//? Instances are "pid_<pid>_luid_<luid>_phys_<n>_eng_<n>_engtype_<type>", sum processes per engine and show the busiest one
				std::map<string, double> usage;
				for (const auto& [name, percent] : engines) {
					if (s_contains_ic(name, adapter.luid)) usage[name.substr(name.find("_phys_"))] += percent;
				}
				double total = 0, encode = 0, decode = 0;
				for (const auto& [engine, percent] : usage) {
					total = max(total, percent);
					if (engine.contains("VideoEncode") or engine.contains("Video Encode") or engine.contains("VideoCodec")) encode = max(encode, percent);
					if (engine.contains("VideoDecode") or engine.contains("Video Decode") or engine.contains("VideoCodec")) decode = max(decode, percent);
				}
				push_limited(gpu.gpu_percent.at("gpu-totals"), clamp(round(total), 0.0, 100.0), width * 2);
				gpu.encoder_utilization = clamp((long long)round(encode), 0ll, 100ll);
				gpu.decoder_utilization = clamp((long long)round(decode), 0ll, 100ll);

				double used = 0;
				for (const auto& [name, bytes] : (adapter.integrated ? shared : dedicated)) {
					if (s_contains_ic(name, adapter.luid)) used += bytes;
				}
				gpu.mem_used = static_cast<long long>(used);
				if (gpu.mem_total > 0) push_limited(gpu.gpu_percent.at("gpu-vram-totals"), clamp(round(used * 100.0 / gpu.mem_total), 0.0, 100.0), width);

				//? Zero means not reported by the driver
				D3DKMT_ADAPTER_PERFDATA perf{};
				if (not query_adapter(adapter.handle, KMTQAITYPE_ADAPTERPERFDATA, perf)) perf = {};
				D3DKMT_NODE_PERFDATA node{};
				if (not query_adapter(adapter.handle, KMTQAITYPE_NODEPERFDATA, node)) node = {};
				if (is_init) {
					supported.temp_info = perf.Temperature > 0;
					supported.mem_clock = perf.MemoryFrequency > 0;
					supported.gpu_clock = node.Frequency > 0;
				}
				if (supported.temp_info and Config::getB("check_temp")) push_limited(gpu.temp, perf.Temperature / 10, 18);
				gpu.mem_clock_speed = static_cast<long long>(perf.MemoryFrequency / 1'000'000);
				gpu.gpu_clock_speed = static_cast<unsigned int>(node.Frequency / 1'000'000);
			}
		}

		void init(const string& shown_gpus) {
			Microsoft::WRL::ComPtr<IDXGIFactory1> factory;
			if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&factory)))) {
				Logger::warning("Failed to create DXGI factory, only NVIDIA GPUs will be detected");
				return;
			}

			const size_t first = gpus.size();
			Microsoft::WRL::ComPtr<IDXGIAdapter1> dxgi_adapter;
			for (UINT i = 0; factory->EnumAdapters1(i, dxgi_adapter.ReleaseAndGetAddressOf()) == S_OK; i++) {
				DXGI_ADAPTER_DESC1 desc;
				if (FAILED(dxgi_adapter->GetDesc1(&desc)) or (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE)) continue;
				const string vendor = desc.VendorId == 0x10DE ? "nvidia" : is_in(desc.VendorId, 0x1002u, 0x1022u) ? "amd" : desc.VendorId == 0x8086 ? "intel" : "";
				if (vendor.empty() or not shown_gpus.contains(vendor) or (vendor == "nvidia" and Nvml::initialized)) continue;

				D3DKMT_OPENADAPTERFROMLUID open { .AdapterLuid = desc.AdapterLuid };
				if (D3DKMTOpenAdapterFromLuid(&open) < 0) open.hAdapter = 0;
				//? Virtual displays show up as copies of the GPU they render on
				D3DKMT_ADAPTERTYPE type{};
				if (query_adapter(open.hAdapter, KMTQAITYPE_ADAPTERTYPE, type) and (type.SoftwareDevice or type.IndirectDisplayDevice)) continue;

				gpu_info gpu;
				gpu.supported_functions.mem_utilization = false;
				gpu.supported_functions.pwr_usage = false;
				gpu.supported_functions.pwr_state = false;
				gpu.supported_functions.pcie_txrx = false;
				D3DKMT_ADAPTER_PERFDATACAPS caps{};
				if (query_adapter(open.hAdapter, KMTQAITYPE_ADAPTERPERFDATA_CAPS, caps) and caps.TemperatureMax > 0) gpu.temp_max = caps.TemperatureMax / 10;
				//? Integrated graphics only reserve a small part of system memory as dedicated
				const bool integrated = desc.DedicatedVideoMemory < (512ull << 20);
				gpu.mem_total = integrated ? desc.SharedSystemMemory : desc.DedicatedVideoMemory;

				string name = Win::to_utf8(desc.Description);
				for (const auto& brand : {"NVIDIA", "AMD", "Intel", "(R)", "(TM)"}) name = s_replace(name, brand, "");
				gpu_names.emplace_back(trim(name));
				gpus.push_back(std::move(gpu));
				adapters.push_back({ fmt::format("luid_0x{:08X}_0x{:08X}", static_cast<uint32_t>(desc.AdapterLuid.HighPart), static_cast<uint32_t>(desc.AdapterLuid.LowPart)), open.hAdapter, integrated });
			}
			if (adapters.empty()) return;

			if (PdhOpenQueryW(nullptr, 0, &query) == ERROR_SUCCESS) {
				engine_counter = pdh_add(query, L"\\GPU Engine(*)\\Utilization Percentage");
				dedicated_counter = pdh_add(query, L"\\GPU Adapter Memory(*)\\Dedicated Usage");
				shared_counter = pdh_add(query, L"\\GPU Adapter Memory(*)\\Shared Usage");
			}
			collect(gpus.data() + first, true);
		}
	}

	void init() {
		const auto& shown_gpus = Config::getS("shown_gpus");
		if (shown_gpus.contains("nvidia")) Nvml::init();
		Dxgi::init(shown_gpus);

		count = static_cast<int>(gpus.size());
		for (const auto& gpu : gpus) {
			const auto& has = gpu.supported_functions;
			gpu_b_height_offsets.push_back(has.gpu_utilization + has.pwr_usage + (has.encoder_utilization or has.decoder_utilization)
				+ (has.mem_total or has.mem_used) * (1 + 2 * (has.mem_total and has.mem_used) + 2 * has.mem_utilization));
			Logger::debug("Found GPU: {}", gpu_names.at(gpu_b_height_offsets.size() - 1));
		}
	}

	//* Collect data from all vendors
	auto collect(bool no_update) -> vector<gpu_info>& {
		if (Runner::stopping or (no_update and not gpus.empty())) return gpus;
		if (gpus.empty()) return gpus;

		// DebugTimer gpu_timer("GPU Total");

		//* Collect data
		Nvml::collect<0>(gpus.data()); // raw pointer to vector data, size == Nvml::device_count
		Dxgi::collect(gpus.data() + Nvml::device_count);

		//* Calculate average usage
		long long avg = 0;
		long long mem_usage_total = 0;
		long long mem_total = 0;
		long long pwr_total = 0;
		for (auto& gpu : gpus) {
			if (gpu.supported_functions.gpu_utilization)
				avg += gpu.gpu_percent.at("gpu-totals").back();
			if (gpu.supported_functions.mem_used)
				mem_usage_total += gpu.mem_used;
			if (gpu.supported_functions.mem_total)
				mem_total += gpu.mem_total;
			if (gpu.supported_functions.pwr_usage)
				pwr_total += gpu.pwr_usage;

			//* Trim vectors if there are more values than needed for graphs
			if (width != 0) {
				//? GPU & memory utilization
				while (cmp_greater(gpu.gpu_percent.at("gpu-totals").size(), width * 2)) gpu.gpu_percent.at("gpu-totals").pop_front();
				while (cmp_greater(gpu.mem_utilization_percent.size(), width)) gpu.mem_utilization_percent.pop_front();
				//? Power usage
				while (cmp_greater(gpu.gpu_percent.at("gpu-pwr-totals").size(), width)) gpu.gpu_percent.at("gpu-pwr-totals").pop_front();
				//? Temperature
				while (cmp_greater(gpu.temp.size(), 18)) gpu.temp.pop_front();
				//? Memory usage
				while (cmp_greater(gpu.gpu_percent.at("gpu-vram-totals").size(), width/2)) gpu.gpu_percent.at("gpu-vram-totals").pop_front();
			}
		}

		shared_gpu_percent.at("gpu-average").push_back(avg / gpus.size());
		if (mem_total != 0)
			shared_gpu_percent.at("gpu-vram-total").push_back(static_cast<long long>(round(mem_usage_total * 100.0 / mem_total)));
		if (gpu_pwr_total_max != 0)
			shared_gpu_percent.at("gpu-pwr-total").push_back(clamp(static_cast<long long>(round(pwr_total * 100.0 / gpu_pwr_total_max)), 0ll, 100ll));

		if (width != 0) {
			while (cmp_greater(shared_gpu_percent.at("gpu-average").size(), width * 2)) shared_gpu_percent.at("gpu-average").pop_front();
			while (cmp_greater(shared_gpu_percent.at("gpu-pwr-total").size(), width * 2)) shared_gpu_percent.at("gpu-pwr-total").pop_front();
			while (cmp_greater(shared_gpu_percent.at("gpu-vram-total").size(), width * 2)) shared_gpu_percent.at("gpu-vram-total").pop_front();
		}

		count = gpus.size();

		return gpus;
	}
}
#endif // GPU_SUPPORT

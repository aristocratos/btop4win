// SPDX-License-Identifier: Apache-2.0
// PDH and graph data helpers shared by the Windows collectors. Include after <windows.h>.

#pragma once

#include <algorithm>
#include <deque>
#include <string>
#include <utility>
#include <vector>

#include <pdh.h>
#include <pdhmsg.h>
#pragma comment(lib, "Pdh.lib")

#include "../btop_log.hpp"
#include "btop_win.hpp"

template <typename T>
inline void push_limited(std::deque<long long>& data, T value, size_t limit) {
	data.push_back(static_cast<long long>(value));
	while (data.size() > std::max<size_t>(1, limit)) data.pop_front();
}

//* Read all instances of a wildcard PDH counter as name -> value
inline std::vector<std::pair<std::string, double>> pdh_array(PDH_HCOUNTER counter) {
	std::vector<std::pair<std::string, double>> out;
	DWORD size{}, count{};
	if (counter == nullptr or PdhGetFormattedCounterArrayW(counter, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100, &size, &count, nullptr) != static_cast<PDH_STATUS>(PDH_MORE_DATA))
		return out;
	std::vector<std::byte> buffer(size);
	auto* items = reinterpret_cast<PDH_FMT_COUNTERVALUE_ITEM_W*>(buffer.data());
	if (PdhGetFormattedCounterArrayW(counter, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100, &size, &count, items) != ERROR_SUCCESS)
		return out;
	for (DWORD i = 0; i < count; i++) {
		if (items[i].FmtValue.CStatus == PDH_CSTATUS_VALID_DATA or items[i].FmtValue.CStatus == PDH_CSTATUS_NEW_DATA)
			out.emplace_back(Win::to_utf8(items[i].szName), items[i].FmtValue.doubleValue);
	}
	return out;
}

inline PDH_HCOUNTER pdh_add(PDH_HQUERY query, const wchar_t* path) {
	PDH_HCOUNTER counter{};
	if (const auto ret = PdhAddEnglishCounterW(query, path, 0, &counter); ret != ERROR_SUCCESS) {
		Logger::debug("PDH counter {} not available: {:#x}", Win::to_utf8(path), static_cast<uint32_t>(ret));
		return nullptr;
	}
	return counter;
}


// SPDX-License-Identifier: Apache-2.0

#include <gtest/gtest.h>

#include "btop_shared.hpp"
#include "btop_tools.hpp"
#include "windows/btop_lhm.hpp"
#include "windows/btop_services.hpp"
#include "windows/btop_win.hpp"

using namespace std::literals;
using speed = std::pair<std::string, std::string>;

TEST(windows, split_io_speed) {
	EXPECT_EQ(Win::split_io_speed("C:\\100"), speed {"C:\\", "100"});
	EXPECT_EQ(Win::split_io_speed("C:100"), speed {"C:\\", "100"});
	EXPECT_EQ(Win::split_io_speed("C:\\:100"), speed {"C:\\", "100"});
	EXPECT_EQ(Win::split_io_speed("C:\\"), speed {});
	EXPECT_EQ(Win::split_io_speed("/mnt:100x"), speed {});
	EXPECT_EQ(Win::split_io_speed(""), speed {});
}

TEST(windows, decode_utf8) {
	const auto str = "a\u00e5\u4e16\U0001F600"s;
	size_t pos = 0;
	for (const char32_t expected : U"a\u00e5\u4e16\U0001F600"s) EXPECT_TRUE(Win::decode_utf8(str, pos) == expected);
	EXPECT_EQ(pos, str.size());
	//? Must always advance on invalid and truncated input
	const auto bad = "\xff\xe4\xb8"s;
	for (pos = 0; pos < bad.size();) {
		const auto old = pos;
		Win::decode_utf8(bad, pos);
		EXPECT_TRUE(pos > old and pos <= bad.size());
		if (pos <= old) break;
	}
}

TEST(windows, text_width) {
	EXPECT_EQ(Tools::ulen("\u00e5\u4e16", false), 2u);
	EXPECT_EQ(Tools::ulen("\u00e5\u4e16", true), 3u);
	EXPECT_EQ(Tools::uresize("\u4e16\u754c", 3, true), "\u4e16"s);
}

TEST(windows, lhm) {
	const auto intel = Lhm::parse(
		"Hardware\tIntel Core i7\tCpu\nCPU Core #1\tTemperature\t51.5\nCPU Core #1 Distance to TjMax\tTemperature\t49\n"
		"CPU Core #2\tTemperature\t53\nCPU Core #1\tClock\t4500\nCPU Package\tTemperature\t60\n"
		"Hardware\tRTX\tGpuNvidia\nCPU Core #3\tTemperature\t70\n");
	EXPECT_EQ(intel.package, 60);
	EXPECT_EQ(intel.cores, std::vector<int> {51, 53});

	const auto amd = Lhm::parse("CCDs Max (Tdie)\tTemperature\t66\nCCD1 (Tdie)\tTemperature\t65\nCore (Tctl/Tdie)\tTemperature\t67\n");
	EXPECT_EQ(amd.package, 67);
	EXPECT_EQ(amd.cores, std::vector<int> {65});

	//? Missing values and fallback to average of the cores
	EXPECT_EQ(Lhm::parse("CPU Package\tTemperature\t\nCPU Core #1\tTemperature\tNaN\nCPU Core #2\tTemperature\t40\nCPU Core #3\tTemperature\t50\n").package, 45);
	EXPECT_EQ(Lhm::parse("").package, 0);

	EXPECT_EQ(Lhm::parse_temp_max("Sensors\n|  +- CPU Core #1 : 40\nParameters\n|  +- CPU Core #1 : (/intelcpu/0/temperature/0)\n|  |  +- TjMax : 100 : 105\n"), 105);
	EXPECT_EQ(Lhm::parse_temp_max("nothing"), 0);
}

TEST(windows, services) {
	Proc::proc_info self;
	const auto services = Services::collect({self});
	EXPECT_TRUE(services.size() > 10);
	//? The service manager itself always has to run RpcSs
	bool found = false;
	for (const auto& service : services) {
		if (service.name != "RpcSs") continue;
		found = true;
		EXPECT_EQ(service.user, "Running"s);
		EXPECT_TRUE(service.ppid > 0);
	}
	EXPECT_TRUE(found);
	EXPECT_EQ(Services::get_config("RpcSs").start, "Auto"s);
	EXPECT_TRUE(Services::next_action("RpcSs", false) == Services::Action::Stop);
	EXPECT_TRUE(Services::control("btop-no-such-service", Services::Action::Start) != 0);
	EXPECT_FALSE(Services::error_text(5).empty());
}

// SPDX-License-Identifier: Apache-2.0
// Just enough of GoogleTest to run the tests with only MSVC installed, see test.sh

#pragma once

#include <cstdio>
#include <string>
#include <vector>

namespace testing {
	inline int failures = 0;
	inline std::vector<std::pair<const char*, void (*)()>> tests;
	struct registrar { registrar(const char* name, void (*func)()) { tests.emplace_back(name, func); } };
	inline void check(bool ok, const char* file, int line, const char* text) {
		if (ok) return;
		failures++;
		std::printf("%s:%d: failed: %s\n", file, line, text);
	}
}

#define TEST(suite, name) \
	static void suite##_##name(); \
	static const testing::registrar suite##_##name##_registrar(#suite "." #name, suite##_##name); \
	static void suite##_##name()
#define EXPECT_EQ(a, ...) testing::check((a) == (__VA_ARGS__), __FILE__, __LINE__, #a " == " #__VA_ARGS__)
#define EXPECT_TRUE(...) testing::check(static_cast<bool>(__VA_ARGS__), __FILE__, __LINE__, #__VA_ARGS__)
#define EXPECT_FALSE(...) EXPECT_TRUE(not (__VA_ARGS__))

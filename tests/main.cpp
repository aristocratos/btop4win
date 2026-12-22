// SPDX-License-Identifier: Apache-2.0
// Entry point for the gtest stand-in in tests/compat

#include <gtest/gtest.h>

int main() {
	for (const auto& [name, func] : testing::tests) func();
	std::printf("%zu tests, %d failed checks\n", testing::tests.size(), testing::failures);
	return testing::failures == 0 ? 0 : 1;
}

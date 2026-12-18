# make test: the self-test (ASan + UBSan) and hardware == scalar round parity.
CXX ?= c++
ARCH := $(shell uname -m)
ifeq ($(ARCH),arm64)
  ISA := -march=armv8-a+aes
else ifeq ($(ARCH),aarch64)
  ISA := -march=armv8-a+aes
else
  ISA := -maes -msse4.1
endif
FLAGS := -std=c++17 -O1 -g -Wall -Wextra -Iinclude -fsanitize=address,undefined -fno-sanitize-recover=all
SRC := test/test_gryponyx.cpp

test:
	@mkdir -p build
	$(CXX) $(FLAGS) $(ISA) $(SRC) -o build/test_hw
	$(CXX) $(FLAGS) $(ISA) -DGRYPONYX_AES_FORCE_SCALAR $(SRC) -o build/test_scalar
	@test "$$(build/test_hw digest)" = "$$(build/test_scalar digest)" || { echo "FAIL: hardware and scalar rounds differ"; exit 1; }
	@echo "hardware == scalar"
	build/test_hw
	build/test_scalar

.PHONY: test

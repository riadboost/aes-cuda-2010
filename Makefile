CXX      ?= g++
CXXFLAGS ?= -O2
# Coding and Decoding (files) are still empty, so their parameters are unused
CXXFLAGS += -Wall -Wextra -Wno-unused-parameter

all: AESLite

AESLite: main.cpp aeslite.cpp aeslite.h
	$(CXX) $(CXXFLAGS) main.cpp aeslite.cpp -o $@

test_aes: tests/test_aes.cpp aeslite.cpp aeslite.h
	$(CXX) $(CXXFLAGS) tests/test_aes.cpp aeslite.cpp -o $@

test: test_aes
	./test_aes
	./tests/compare_openssl.sh ./test_aes

clean:
	rm -f AESLite test_aes

.PHONY: all test clean

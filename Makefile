CXX      ?= g++
NVCC     ?= nvcc
CXXFLAGS ?= -O2
# Coding and Decoding (files) are still empty, so their parameters are unused
CXXFLAGS += -Wall -Wextra -Wno-unused-parameter

all: AESLite

AESLite: main.cpp aeslite.cpp aeslite.h
	$(CXX) $(CXXFLAGS) main.cpp aeslite.cpp -o $@

test_aes: tests/test_aes.cpp aeslite.cpp aeslite.h aes_core.h
	$(CXX) $(CXXFLAGS) tests/test_aes.cpp aeslite.cpp -o $@

test: test_aes
	./test_aes
	./tests/compare_openssl.sh ./test_aes

# needs the CUDA Toolkit to build, and an NVIDIA GPU to run
test_cuda: tests/test_cuda.cu aeslite.cu aeslite.cpp aeslite.h aes_core.h aeslite_cuda.h
	$(NVCC) -O2 tests/test_cuda.cu aeslite.cu aeslite.cpp -o $@

check-cuda: test_cuda
	./test_cuda

# same tests, with leak and out-of-bounds detection
sanitize:
	$(CXX) $(CXXFLAGS) -g -fsanitize=address,undefined tests/test_aes.cpp aeslite.cpp -o test_aes_san
	./test_aes_san
	$(CXX) $(CXXFLAGS) -g -fsanitize=address,undefined main.cpp aeslite.cpp -o AESLite_san
	./AESLite_san > /dev/null

clean:
	rm -f AESLite test_aes test_cuda AESLite_san test_aes_san

.PHONY: all test check-cuda sanitize clean

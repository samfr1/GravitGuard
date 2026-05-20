# GravitGuard Linux build — Makefile alternative to CMake.
# Usage:
#   make           # build libguard.so + gravitguard launcher (Release)
#   make DEBUG=1   # build with -O0 -g -DGUARD_DEBUG
#   make install   # install to PREFIX (defaults to /usr/local)
#   make clean
#
# JAVA_HOME must be exported and point at a JDK that contains include/jni.h
# and include/linux/jni_md.h.

PREFIX ?= /usr/local
BUILD_DIR ?= build
SRC_DIR := src
INC_DIR := include

CXX ?= g++
CXXSTD := -std=c++20

ifndef JAVA_HOME
$(error JAVA_HOME is not set. Point it at a JDK install.)
endif

ifeq ($(DEBUG),1)
OPT := -O0 -g -DGUARD_DEBUG
else
OPT := -O2 -DNDEBUG
endif

COMMON_FLAGS := $(CXXSTD) $(OPT) \
	-Wall -Wno-unused-parameter -Wno-unused-function \
	-fstack-protector-strong -D_FORTIFY_SOURCE=2 \
	-I$(INC_DIR) \
	-I$(JAVA_HOME)/include \
	-I$(JAVA_HOME)/include/linux

SO_CXXFLAGS := $(COMMON_FLAGS) -fPIC -fvisibility=hidden
SO_LDFLAGS  := -shared \
	-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack \
	-Wl,--as-needed
SO_LIBS     := -ldl -lpthread

EXE_CXXFLAGS := $(COMMON_FLAGS)
EXE_LDFLAGS  := -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack
EXE_LIBS     := -ldl

SO_SRCS := \
	$(SRC_DIR)/guard_linux.cpp \
	$(SRC_DIR)/hooks_linux.cpp \
	$(SRC_DIR)/memory_scanner.cpp \
	$(SRC_DIR)/agent_linux.cpp

SO_OBJS := $(SO_SRCS:$(SRC_DIR)/%.cpp=$(BUILD_DIR)/%.o)

EXE_SRCS := $(SRC_DIR)/launcher_linux.cpp
EXE_OBJS := $(EXE_SRCS:$(SRC_DIR)/%.cpp=$(BUILD_DIR)/%.exe.o)

SO_TARGET  := $(BUILD_DIR)/libguard.so
EXE_TARGET := $(BUILD_DIR)/gravitguard

.PHONY: all clean install
all: $(SO_TARGET) $(EXE_TARGET)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.cpp | $(BUILD_DIR)
	$(CXX) $(SO_CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/%.exe.o: $(SRC_DIR)/%.cpp | $(BUILD_DIR)
	$(CXX) $(EXE_CXXFLAGS) -c $< -o $@

$(SO_TARGET): $(SO_OBJS)
	$(CXX) $(SO_LDFLAGS) -o $@ $^ $(SO_LIBS)

$(EXE_TARGET): $(EXE_OBJS)
	$(CXX) $(EXE_LDFLAGS) -o $@ $^ $(EXE_LIBS)

install: all
	install -d $(DESTDIR)$(PREFIX)/lib
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(SO_TARGET) $(DESTDIR)$(PREFIX)/lib/
	install -m 0755 $(EXE_TARGET) $(DESTDIR)$(PREFIX)/bin/

clean:
	rm -rf $(BUILD_DIR)

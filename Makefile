include $(DEVKITPRO)/libounce/switch2_cpu.mk
PREFIX ?= $(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-
ARCH := $(SWITCH2_CPU) -mtp=soft -fPIE
SDK := $(DEVKITPRO)/libounce

SimpleFTP.nro: main.c Makefile
	mkdir -p build
	$(PREFIX)gcc $(ARCH) -O3 -std=gnu11 -Wall -Wextra -Werror -D__SWITCH__ -D__SWITCH2__ -I$(SDK)/include -ffunction-sections -fdata-sections -specs=$(SDK)/switch.specs -Wl,--gc-sections main.c -L$(SDK)/lib -Wl,--start-group -lounce -lpthread -lm -Wl,--end-group -o build/SimpleFTP.elf
	$(DEVKITPRO)/tools/bin/nacptool --create SimpleFTP SimpleFTP 1.0.1 build/SimpleFTP.nacp
	$(DEVKITPRO)/tools/bin/elf2nro build/SimpleFTP.elf $@ --nacp=build/SimpleFTP.nacp

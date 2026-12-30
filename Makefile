# Host-only ICK, independent of the compiler being checked.
ifeq ($(filter /%,$(ICK)),)
$(error set ICK to the absolute qualified host compiler)
endif
FLAGS := -std=gnu11 -fno-link-libatomic -Wall -Wextra -Werror -O2
LIBS := -lcrypto -lz
OUT ?= build

.PHONY: all check
all: $(OUT)/read-dex
$(OUT):
	mkdir -p "$@"
$(OUT)/read-dex: read_dex.c code_items.h | $(OUT)
	"$(ICK)" $(FLAGS) $< $(LIBS) -o "$@"
$(OUT)/fixture: fixture.c | $(OUT)
	"$(ICK)" $(FLAGS) $< $(LIBS) -o "$@"
$(OUT)/mutate: mutate.c | $(OUT)
	"$(ICK)" $(FLAGS) $< $(LIBS) -o "$@"

define reject
	"$(OUT)/mutate" "$(CASE)/valid.dex" $(1) "$(CASE)/$(1).dex"
	"$(OUT)/read-dex" "$(CASE)/$(1).dex" > "$(CASE)/$(1).tsv" 2> "$(CASE)/$(1).err" && exit 1 || test $$? -eq 1
	grep -Fx 'FAIL $(2)' "$(CASE)/$(1).err"
endef

check: $(OUT)/read-dex $(OUT)/fixture $(OUT)/mutate
	$(eval CASE := $(shell mktemp -d "$(OUT)/check.XXXXXXXX"))
	test -n "$(CASE)"
	"$(OUT)/fixture" "$(CASE)/valid.dex"
	"$(OUT)/read-dex" "$(CASE)/valid.dex" > "$(CASE)/records.tsv"
	cmp expected.tsv "$(CASE)/records.tsv"
	"$(OUT)/read-dex" --operations "$(CASE)/valid.dex" > "$(CASE)/extended.tsv"
	grep -E '^(new-instance|check-cast|invoke-super)' "$(CASE)/extended.tsv" > "$(CASE)/operations.tsv"
	cmp operations.tsv "$(CASE)/operations.tsv"
	grep -Ev '^(new-instance|check-cast|invoke-super)' "$(CASE)/extended.tsv" > "$(CASE)/ordinary.tsv"
	cmp expected.tsv "$(CASE)/ordinary.tsv"
	$(call reject,opcode,invalid DEX 035 opcode)
	$(call reject,branch,invalid DEX branch target)
	$(call reject,invoke,invalid invoke argument word count)
	$(call reject,try,DEX try offset does not name a handler)
	$(call reject,jni,method code disagrees with native or abstract flags)
	"$(OUT)/mutate" "$(CASE)/valid.dex" descriptor "$(CASE)/changed.dex"
	"$(OUT)/read-dex" "$(CASE)/changed.dex" > "$(CASE)/changed.tsv"
	sed 's/sink(\[I)/sink(Ljava\/lang\/Object;)/g' expected.tsv > "$(CASE)/changed-expected.tsv"
	cmp "$(CASE)/changed-expected.tsv" "$(CASE)/changed.tsv"
	printf 'PASS independent DEX read, five malformed inputs, changed descriptor\n'

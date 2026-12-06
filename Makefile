VERSION ?= 1.0.0
MAIN_CLASS := dev.frizensqd.envshield.Main
TEST_CLASS := dev.frizensqd.envshield.EnvShieldTestSuite

MAIN_SRC := src/main/java
TEST_SRC := src/test/java
BUILD_DIR := build
MAIN_CLASSES := $(BUILD_DIR)/classes/main
TEST_CLASSES := $(BUILD_DIR)/classes/test
ARTIFACT_DIR := release-artifacts
JAR_FILE := $(ARTIFACT_DIR)/envshield-audit-v$(VERSION).jar

JAVAC_FLAGS := --release 21 -Xlint:all -Werror -encoding UTF-8

.PHONY: all clean compile test jar smoke

all: clean test jar

clean:
	rm -rf $(BUILD_DIR)

compile:
	mkdir -p $(MAIN_CLASSES)
	find $(MAIN_SRC) -name '*.java' > $(BUILD_DIR)/main-sources.list
	javac $(JAVAC_FLAGS) -d $(MAIN_CLASSES) @$(BUILD_DIR)/main-sources.list

test: compile
	mkdir -p $(TEST_CLASSES)
	find $(TEST_SRC) -name '*.java' > $(BUILD_DIR)/test-sources.list
	javac $(JAVAC_FLAGS) -cp $(MAIN_CLASSES) -d $(TEST_CLASSES) @$(BUILD_DIR)/test-sources.list
	java -cp $(MAIN_CLASSES):$(TEST_CLASSES) $(TEST_CLASS)

jar: compile
	mkdir -p $(ARTIFACT_DIR)
	printf "Manifest-Version: 1.0\nMain-Class: $(MAIN_CLASS)\nImplementation-Title: envshield-audit\nImplementation-Version: $(VERSION)\nImplementation-Vendor: FrizenSQD\n" > $(BUILD_DIR)/MANIFEST.MF
	jar cfm $(JAR_FILE) $(BUILD_DIR)/MANIFEST.MF -C $(MAIN_CLASSES) .
	@ls -lh $(JAR_FILE)

smoke: jar
	java -jar $(JAR_FILE) --version
	java -jar $(JAR_FILE) scan . --fail-on-findings --no-color

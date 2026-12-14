// Simple assertion-based unit tests — no external framework needed.
// Compile separately from main.cpp:
//   g++ -std=c++17 -Iinclude tests/test_engine.cpp src/SecurityEvent.cpp src/DecisionEngine.cpp -o run_tests
//   ./run_tests

#include "SecurityEvent.h"
#include "LoginFailure.h"
#include "PortScan.h"
#include "MalwareAlert.h"
#include "LoginRule.h"
#include "PortScanRule.h"
#include "MalwareRule.h"
#include "FileTampering.h"
#include "FileTamperingRule.h"
#include "DecisionEngine.h"
#include "DecisionStrategy.h"
#include "Action.h"

#include <iostream>
#include <cassert>

int testsRun = 0;
int testsPassed = 0;

void check(bool condition, const std::string& testName) {
    testsRun++;
    if (condition) {
        testsPassed++;
        std::cout << "[PASS] " << testName << std::endl;
    } else {
        std::cout << "[FAIL] " << testName << std::endl;
    }
}

void test_low_attempt_login_is_not_blocked() {
    BalancedStrategy strategy;
    DecisionEngine engine(&strategy);
    engine.addRule(new LoginRule(5));

    LoginFailure event("1.2.3.4", 2, "test", 1); // low severity, low attempts
    Action* action = engine.decide(&event);

    check(action->getName() != "BlockIP", "Low-severity single login failure should not be blocked");
    delete action;
}

void test_high_attempt_login_gets_blocked_eventually() {
    BalancedStrategy strategy;
    DecisionEngine engine(&strategy);
    engine.addRule(new LoginRule(5));

    // Simulate repeated high-severity failed logins from the same IP —
    // historical frequency factor should push DCS up over calls.
    Action* lastAction = nullptr;
    for (int i = 0; i < 6; i++) {
        LoginFailure event("9.9.9.9", 9, "test", 8); // high severity, high attempts
        delete lastAction;
        lastAction = engine.decide(&event);
    }

    check(lastAction->getName() == "BlockIP",
          "Repeated high-severity login failures should eventually trigger BlockIP");
    delete lastAction;
}

void test_malware_from_bad_source_quarantines_under_strict() {
    StrictStrategy strategy;
    DecisionEngine engine(&strategy);
    engine.addRule(new MalwareRule());
    engine.setReputation("5.5.5.5", 1.0); // known-bad source

    MalwareAlert event("5.5.5.5", 9, "test", "TrojanX");
    Action* action = engine.decide(&event);

    check(action->getName() == "QuarantineDevice",
          "Malware alert from a known-bad source should trigger quarantine under Strict");
    delete action;
}

void test_notify_tier_never_contains() {
    // DCS = 0.315 + 0.25 + 0.04 + 0.10 = 0.705: above Balanced notify (0.60),
    // below Balanced block (0.85). Must notify, not quarantine.
    BalancedStrategy strategy;
    DecisionEngine engine(&strategy);
    engine.addRule(new MalwareRule());

    MalwareAlert event("5.5.5.6", 9, "test", "TrojanX");
    Action* action = engine.decide(&event);

    check(action->getName() == "NotifyAdmin",
          "DCS between notify and block thresholds should notify only");
    delete action;
}

void test_strategy_changes_decision() {
    StrictStrategy strict;
    RelaxedStrategy relaxed;
    DecisionEngine strictEngine(&strict);
    DecisionEngine relaxedEngine(&relaxed);
    strictEngine.addRule(new MalwareRule());
    relaxedEngine.addRule(new MalwareRule());
    strictEngine.setReputation("7.7.7.7", 1.0);
    relaxedEngine.setReputation("7.7.7.7", 1.0);

    MalwareAlert event("7.7.7.7", 9, "test", "TrojanX"); // DCS = 0.805
    Action* strictAction = strictEngine.decide(&event);
    Action* relaxedAction = relaxedEngine.decide(&event);

    check(strictAction->getName() == "QuarantineDevice" && relaxedAction->getName() == "NotifyAdmin",
          "The same event should be contained under Strict and only notified under Relaxed");
    delete strictAction;
    delete relaxedAction;
}

void test_unmatched_event_falls_back_to_ignore() {
    BalancedStrategy strategy;
    DecisionEngine engine(&strategy); // no rules added

    PortScan event("8.8.8.8", 5, "test", 20);
    Action* action = engine.decide(&event);

    check(action->getName() == "Ignore", "Event with no matching rule should default to Ignore");
    delete action;
}

void test_high_severity_file_tampering_quarantines() {
    // DCS = 0.28 + 0.225 + 0.04 + 0.20 = 0.745 >= Strict block threshold 0.70
    StrictStrategy strategy;
    DecisionEngine engine(&strategy);
    engine.addRule(new FileTamperingRule());
    engine.setReputation("192.168.1.22", 1.0);

    FileTampering event("192.168.1.22", 8, "test", "/etc/passwd");
    Action* action = engine.decide(&event);

    check(action->getName() == "QuarantineDevice",
          "High-severity file tampering should trigger quarantine");
    delete action;
}

void test_strict_strategy_blocks_more_easily_than_relaxed() {
    StrictStrategy strict;
    RelaxedStrategy relaxed;

    check(strict.blockThreshold() < relaxed.blockThreshold(),
          "Strict strategy should have a lower block threshold than Relaxed");
}

int main() {
    test_low_attempt_login_is_not_blocked();
    test_high_attempt_login_gets_blocked_eventually();
    test_malware_from_bad_source_quarantines_under_strict();
    test_notify_tier_never_contains();
    test_strategy_changes_decision();
    test_unmatched_event_falls_back_to_ignore();
    test_high_severity_file_tampering_quarantines();
    test_strict_strategy_blocks_more_easily_than_relaxed();

    std::cout << "\n" << testsPassed << "/" << testsRun << " tests passed." << std::endl;
    return (testsPassed == testsRun) ? 0 : 1;
}

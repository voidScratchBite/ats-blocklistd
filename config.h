#pragma once

#include <memory>
#include <string>
#include <unordered_set>
#include <vector>

namespace ats_blocklistd {

enum class MatchType { Prefix, Exact };

struct PathEntry {
  std::string
      path; // Stored without leading '/' to match TSUrlPathGet() ("/" -> "")
  MatchType match_type = MatchType::Prefix;
  std::vector<std::string> skip_headers;
};

struct Rule {
  std::string name;
  std::unordered_set<int> statuses;
  std::vector<PathEntry> paths;
};

struct RuleSet {
  bool report_mtls_failures =
      true; // Global mode only; ignored by remap instances
  std::vector<Rule> rules;
};

// Loads and validates a YAML rule file. Returns nullptr on error and writes
// details to err_out.
std::shared_ptr<const RuleSet> load_yaml_ruleset(const std::string &filepath,
                                                 std::string &err_out);

} // namespace ats_blocklistd

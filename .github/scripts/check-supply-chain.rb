#!/usr/bin/env ruby
# frozen_string_literal: true

# Copyright 2026 FerrisCD Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Supply-chain policy checks for FerrisCD.
#
# Shared by `.github/workflows/ci.yml` (every PR) and
# `.github/workflows/security-audit.yml` (weekly cron) so the enforced policy and the
# documented one cannot drift:
#   1. every third-party `uses:` is pinned to a full 40-char commit SHA;
#   2. no workflow signs a mutable tag, and no long-lived cosign key material exists;
#   3. every cargo-deny / cargo-audit advisory exception carries a reason and an unexpired date.

require "date"
require "strscan"

ROOT = File.expand_path("../..", __dir__)
Dir.chdir(ROOT)

errors = []
workflows = Dir.glob(".github/workflows/*.{yml,yaml}").sort
action_files = Dir.glob(".github/actions/**/action.{yml,yaml}").sort

# 1. Immutable action pins.
(workflows + action_files).each do |file|
  File.readlines(file).each_with_index do |line, idx|
    next unless line =~ /^\s*-?\s*uses:\s*([^\s#]+)/

    ref = Regexp.last_match(1).gsub(/\A["']|["']\z/, "")
    next if ref.start_with?("./", "docker://")

    unless ref =~ %r{\A[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}\z}
      errors << "#{file}:#{idx + 1}: unpinned action reference `#{ref}` (must pin 40-char commit SHA)"
    end
  end
end

# 2. Sign by immutable digest only, never a mutable tag or long-lived key.
#    Shell line continuations are joined first so cosmetic reformatting cannot bypass the checks.
release = ".github/workflows/release.yml"
([release] + action_files).select { |file| File.file?(file) }.each do |file|
  joined = File.read(file).gsub(/\\\n\s*/, " ")

  joined.each_line do |line|
    next unless line =~ /^\s*cosign\s+(sign|attest|verify)/

    unless line.include?("${IMAGE_REF}")
      errors << "#{file}: cosign must target ${IMAGE_REF} (immutable digest), got: #{line.strip}"
    end

    if line =~ /needs\.metadata\.outputs\.(tag|version)/
      errors << "#{file}: cosign must never interpolate a mutable tag/version output: #{line.strip}"
    end
  end
end

Dir.glob(".github/**/*").select { |path| File.file?(path) && path != ".github/scripts/check-supply-chain.rb" }.each do |file|
  source = File.read(file)
  errors << "#{file}: long-lived cosign key material reference" if source =~ /COSIGN_PRIVATE_KEY|COSIGN_PASSWORD|cosign\.key/
end

# 3. Time-bounded advisory exceptions must stay live in both policy files.
def check_expiry(errors, label, id, expiry)
  if expiry.nil?
    errors << "#{label}: advisory exception #{id} is missing an `expires: YYYY-MM-DD` annotation"
    return
  end

  errors << "#{label}: advisory exception #{id} expired on #{expiry}" if Date.today > Date.iso8601(expiry)
rescue ArgumentError
  errors << "#{label}: advisory exception #{id} has a malformed expiry `#{expiry}`"
end

# Tokenize only [advisories].ignore, preserving comments and quoted strings.
# Reject unsupported entry syntax rather than silently missing an exception.
quoted = /"(?:\\.|[^"\\\n])*"|'[^'\n]*'/
deny_entry = /\{[ \t]*id[ \t]*=[ \t]*(#{quoted})[ \t]*,[ \t]*reason[ \t]*=[ \t]*(#{quoted})[ \t]*\}/

def ignore_values(path)
  section = File.read(path)[/^[ \t]*\[advisories\][ \t]*(?:\#[^\n]*)?\n(.*?)(?=^[ \t]*\[[^\]\n]+\][ \t]*(?:\#[^\n]*)?$|\z)/m, 1]
  assignment = section&.match(/^[ \t]*ignore[ \t]*=[ \t]*\[/)
  abort "#{path}: expected [advisories].ignore array" unless assignment
  StringScanner.new(assignment.post_match)
end

read_ids = lambda do |path, deny|
  ids = []
  comments = []
  values = ignore_values(path)
  loop do
    values.skip(/\s+/)
    break if values.scan(/\]/)
    if (comment = values.scan(/\#[^\n]*/))
      comments << comment
      next
    end
    if deny && values.scan(deny_entry)
      id = values[1][1...-1]
      reason = values[2][1...-1]
    elsif (value = values.scan(quoted))
      id = value[1...-1]
      errors << "#{path}: #{id} must use table form with reason and expires:" if deny
      reason = comments.join("\n")
    else
      abort "#{path}: unsupported advisory exception near #{values.peek(50).inspect}"
    end
    errors << "#{path}: duplicate advisory exception #{id}" if ids.include?(id)
    expiry = reason[/\bexpires:[ \t]*(\d{4}-\d{2}-\d{2})\b/i, 1]
    justification = reason.gsub(/\bexpires:[ \t]*\d{4}-\d{2}-\d{2}/i, "")
    errors << "#{path}: advisory exception #{id} is missing a reason" unless justification.match?(/[[:alnum:]]/)
    check_expiry(errors, path, id, expiry)
    ids << id
    comments.clear
    values.skip(/\s*/)
    unless values.scan(/,/) || values.check(/\]/)
      abort "#{path}: expected comma or closing bracket after #{id}"
    end
    # Trailing comments describe the previous value, not the next exception.
    values.skip(/[ \t]*\#[^\n]*/)
  end
  ids.sort
end

deny_ids = read_ids.call("deny.toml", true)
audit_ids = read_ids.call(".cargo/audit.toml", false)
unless deny_ids == audit_ids
  errors << "advisory ignore lists differ: deny-only #{deny_ids - audit_ids}; audit-only #{audit_ids - deny_ids}"
end

if errors.empty?
  puts "OK: #{workflows.length} workflows and #{action_files.length} composite actions enforce immutable SHA pins."
  puts "OK: cosign targets only immutable digests; no long-lived cosign keys found."
  puts "OK: every cargo-deny/cargo-audit advisory exception is documented and unexpired."
else
  abort(errors.join("\n"))
end

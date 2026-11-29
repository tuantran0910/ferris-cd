#!/usr/bin/env ruby
# frozen_string_literal: true

require "fileutils"
require "open3"
require "rbconfig"
require "tmpdir"

first = "RUSTSEC-2026-0001"
second = "RUSTSEC-2026-0002"
expiry = "2999-12-31"
deny_entry = ->(id) { %({ id = "#{id}", reason = "Feature is disabled; expires: #{expiry}" }) }
audit_entry = ->(id) { "# Feature is disabled\n# Expires: #{expiry}\n\"#{id}\",\n" }

cases = [
  ["valid single-line deny list", deny_entry.call(first), "\n#{audit_entry.call(first)}", nil],
  ["bare entry in single-line deny list", %Q("#{first}"), "\n#{audit_entry.call(first)}", "#{first} must use table form"],
  ["adjacent audit entry has no expiry", "#{deny_entry.call(first)}, #{deny_entry.call(second)}",
   "\n#{audit_entry.call(first)}# Feature is disabled\n\"#{second}\",\n", "#{second} is missing an `expires:"],
  ["ignore lists must agree", deny_entry.call(first), "\n#{audit_entry.call(second)}",
   "advisory ignore lists differ: deny-only [\"#{first}\"]; audit-only [\"#{second}\"]"]
]

Dir.mktmpdir("supply-chain-test") do |root|
  FileUtils.mkdir_p([File.join(root, ".github/scripts"), File.join(root, ".cargo")])
  script = File.join(root, ".github/scripts/check-supply-chain.rb")
  FileUtils.cp(File.join(__dir__, "check-supply-chain.rb"), script)
  cases.each do |name, deny, audit, expected_error|
    File.write(File.join(root, "deny.toml"), "[advisories]\nignore = [#{deny}]\n")
    File.write(File.join(root, ".cargo/audit.toml"), "[advisories]\nignore = [#{audit}]\n")
    output, status = Open3.capture2e(RbConfig.ruby, script)
    passed = expected_error ? !status.success? && output.include?(expected_error) : status.success?
    abort "FAIL: #{name}\n#{output}" unless passed

    puts "PASS: #{name}"
  end
end

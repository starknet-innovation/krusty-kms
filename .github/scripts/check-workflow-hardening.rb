#!/usr/bin/env ruby
# frozen_string_literal: true

# Enforce baseline security hardening invariants across GitHub Actions workflows:
#   1. Top-level `permissions` must be explicitly declared; neither top-level nor
#      job-level `permissions` may be `write-all` (or an unexpected scalar).
#   2. Every non-reusable job must declare `timeout-minutes` (positive integer <= 120).
#   3. Every `actions/checkout` step (matched case-insensitively) must set
#      `with.persist-credentials: false`.
#   4. Shell `run:` blocks must not interpolate `${{ ... }}` directly (pass values via `env:`).
#   5. YAML aliases and duplicate mapping keys are rejected so last-key-wins
#      semantics cannot bypass validation.
#
# Uses Psych's YAML AST (matching check-workflow-actions-pinned.rb) so quoting,
# flow-style mappings, and explicit keys cannot bypass validation.

require "psych"
require "set"

WORKFLOW_GLOB = ".github/workflows/*.{yml,yaml}"
MAX_TIMEOUT_MINUTES = 120
EXPRESSION_INTERPOLATION = /\$\{\{/.freeze

def annotation(file, node, message)
  line = node.respond_to?(:start_line) ? node.start_line + 1 : 1
  warn "::error file=#{file},line=#{line}::#{message}"
end

def mapping_entries(node)
  return [] unless node.is_a?(Psych::Nodes::Mapping)

  entries = []
  node.children.each_slice(2) do |k, v|
    key = k.is_a?(Psych::Nodes::Scalar) ? k.value : nil
    entries << [key, k, v]
  end
  entries
end

def mapping_lookup(node, target_key)
  mapping_entries(node).find { |key, _, _| key == target_key }
end

# Fail closed on YAML aliases and duplicate mapping keys anywhere in the AST.
def validate_structure(file, node)
  if node.is_a?(Psych::Nodes::Alias)
    annotation(file, node, "YAML aliases are forbidden in workflows")
    return false
  end

  valid = true
  if node.is_a?(Psych::Nodes::Mapping)
    seen = Set.new
    node.children.each_slice(2) do |k, v|
      if k.is_a?(Psych::Nodes::Scalar)
        if seen.include?(k.value)
          annotation(file, k, "duplicate YAML mapping key `#{k.value}` is forbidden in workflows")
          valid = false
        else
          seen.add(k.value)
        end
      end
      valid &&= validate_structure(file, k)
      valid &&= validate_structure(file, v)
    end
    return valid
  end

  return true unless node.respond_to?(:children) && node.children

  node.children.each do |child|
    valid &&= validate_structure(file, child)
  end
  valid
end

def validate_permissions_value(file, scope, key_node, val_node)
  if val_node.is_a?(Psych::Nodes::Scalar)
    if val_node.value == "write-all"
      annotation(file, val_node, "#{scope} `permissions: write-all` is forbidden")
      return false
    end
    return true if val_node.value == "read-all" || val_node.value.empty?

    annotation(file, val_node, "unexpected #{scope} `permissions` scalar: #{val_node.value}")
    return false
  end

  return true if val_node.is_a?(Psych::Nodes::Mapping)

  annotation(file, key_node, "#{scope} `permissions` must be a mapping or `read-all`")
  false
end

def validate_top_level_permissions(file, root)
  entry = mapping_lookup(root, "permissions")
  unless entry
    annotation(file, root, "workflow must declare explicit top-level `permissions`")
    return false
  end

  validate_permissions_value(file, "workflow top-level", entry[1], entry[2])
end

def validate_job_permissions(file, job_name, job_node)
  entry = mapping_lookup(job_node, "permissions")
  return true unless entry

  validate_permissions_value(file, "job `#{job_name}`", entry[1], entry[2])
end

def validate_timeout(file, job_name, job_key_node, job_node)
  entry = mapping_lookup(job_node, "timeout-minutes")
  unless entry
    annotation(file, job_key_node, "job `#{job_name}` must declare `timeout-minutes`")
    return false
  end

  _, _, val_node = entry
  unless val_node.is_a?(Psych::Nodes::Scalar) && /\A[0-9]+\z/.match?(val_node.value)
    annotation(file, val_node, "job `#{job_name}` `timeout-minutes` must be a positive integer")
    return false
  end

  minutes = val_node.value.to_i
  if minutes <= 0 || minutes > MAX_TIMEOUT_MINUTES
    annotation(
      file,
      val_node,
      "job `#{job_name}` `timeout-minutes` (#{minutes}) must be between 1 and #{MAX_TIMEOUT_MINUTES}"
    )
    return false
  end

  true
end

def checkout_action?(uses_value)
  uses_value.strip.downcase.start_with?("actions/checkout@")
end

def validate_checkout_step(file, job_name, step_node, uses_node)
  with_entry = mapping_lookup(step_node, "with")
  unless with_entry && with_entry[2].is_a?(Psych::Nodes::Mapping)
    annotation(
      file,
      uses_node,
      "job `#{job_name}` actions/checkout step must set `with.persist-credentials: false`"
    )
    return false
  end

  persist_entry = mapping_lookup(with_entry[2], "persist-credentials")
  unless persist_entry
    annotation(
      file,
      uses_node,
      "job `#{job_name}` actions/checkout step must set `persist-credentials: false`"
    )
    return false
  end

  val_node = persist_entry[2]
  if val_node.is_a?(Psych::Nodes::Scalar) && val_node.value.strip.downcase == "false"
    return true
  end

  annotation(
    file,
    val_node,
    "job `#{job_name}` actions/checkout `persist-credentials` must be `false`"
  )
  false
end

def validate_run_step(file, job_name, run_key_node, run_node)
  unless run_node.is_a?(Psych::Nodes::Scalar)
    annotation(file, run_key_node, "job `#{job_name}` `run:` value must be a scalar string")
    return false
  end
  return true unless EXPRESSION_INTERPOLATION.match?(run_node.value)

  annotation(
    file,
    run_node,
    "job `#{job_name}` `run:` block must not interpolate `${{ ... }}` directly; pass values via `env:`"
  )
  false
end

def validate_steps(file, job_name, job_node)
  steps_entry = mapping_lookup(job_node, "steps")
  return true unless steps_entry

  steps_node = steps_entry[2]
  unless steps_node.is_a?(Psych::Nodes::Sequence)
    annotation(file, steps_entry[1], "job `#{job_name}` `steps` must be a sequence")
    return false
  end

  valid = true
  steps_node.children.each do |step_node|
    unless step_node.is_a?(Psych::Nodes::Mapping)
      annotation(file, step_node, "job `#{job_name}` step must be a mapping")
      valid = false
      next
    end

    uses_entry = mapping_lookup(step_node, "uses")
    if uses_entry && uses_entry[2].is_a?(Psych::Nodes::Scalar) && checkout_action?(uses_entry[2].value)
      valid &&= validate_checkout_step(file, job_name, step_node, uses_entry[2])
    end

    run_entry = mapping_lookup(step_node, "run")
    if run_entry
      valid &&= validate_run_step(file, job_name, run_entry[1], run_entry[2])
    end
  end
  valid
end

def validate_jobs(file, root)
  jobs_entry = mapping_lookup(root, "jobs")
  unless jobs_entry
    annotation(file, root, "workflow must declare `jobs`")
    return [false, 0]
  end

  jobs_node = jobs_entry[2]
  unless jobs_node.is_a?(Psych::Nodes::Mapping)
    annotation(file, jobs_entry[1], "`jobs` must be a mapping")
    return [false, 0]
  end

  valid = true
  job_count = 0
  mapping_entries(jobs_node).each do |job_name, job_key_node, job_node|
    unless job_name && job_node.is_a?(Psych::Nodes::Mapping)
      annotation(file, job_key_node, "each entry under `jobs` must map a job ID to a mapping")
      valid = false
      next
    end

    job_count += 1
    valid &&= validate_job_permissions(file, job_name, job_node)

    # Reusable workflow calls (`jobs.<id>.uses`) cannot declare `timeout-minutes` or `steps`.
    next if mapping_lookup(job_node, "uses")

    valid &&= validate_timeout(file, job_name, job_key_node, job_node)
    valid &&= validate_steps(file, job_name, job_node)
  end

  [valid, job_count]
end

def default_workflows
  files = Dir.glob(WORKFLOW_GLOB).sort
  return files unless files.empty?

  warn "::error::no workflow files found under .github/workflows"
  exit 1
end

workflow_files = ARGV.empty? ? default_workflows : ARGV
valid = true
total_jobs = 0

workflow_files.each do |file|
  begin
    document = Psych.parse_file(file)
    unless document && document.root.is_a?(Psych::Nodes::Mapping)
      warn "::error file=#{file}::workflow YAML is empty or not a mapping"
      valid = false
      next
    end

    root = document.root
    struct_ok = validate_structure(file, root)
    perm_ok = validate_top_level_permissions(file, root)
    jobs_ok, job_count = validate_jobs(file, root)
    valid &&= struct_ok && perm_ok && jobs_ok
    total_jobs += job_count
  rescue Errno::ENOENT, Errno::EACCES => error
    warn "::error file=#{file}::workflow cannot be read: #{error.message}"
    valid = false
  rescue Psych::SyntaxError => error
    warn "::error file=#{file},line=#{error.line}::invalid workflow YAML: #{error.problem}"
    valid = false
  end
end

exit 1 unless valid

puts "Workflow hardening checks passed (#{workflow_files.length} workflows, #{total_jobs} jobs)."

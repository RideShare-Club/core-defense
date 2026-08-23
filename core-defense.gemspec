# frozen_string_literal: true

require_relative "lib/core_defense/version"

Gem::Specification.new do |spec|
  spec.name          = "core-defense"
  spec.version       = CoreDefense::VERSION
  spec.authors       = ["TripShare"]
  spec.summary       = "Shared security, firewall, scanner protection, and defense rules for Rails apps"
  spec.description   = "Shared Rack::Attack patterns, probe blocking, sensitive route constraints, and format protection for Rails applications."
  spec.required_ruby_version = ">= 3.0.0"

  spec.files = Dir["lib/**/*", "README.md", "core-defense.gemspec"]
  spec.require_paths = ["lib"]

  spec.add_dependency "rack", ">= 2.0"
  spec.add_dependency "rack-attack", ">= 6.0"
end

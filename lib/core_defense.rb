# frozen_string_literal: true

require_relative "core_defense/version"
require_relative "core_defense/scam_patterns"
require_relative "core_defense/route_constraints"
require_relative "core_defense/controller_concerns"
require_relative "core_defense/rack_attack"

if defined?(Rails::Railtie)
  require_relative "core_defense/railtie"
end

module CoreDefense
  def self.configure_rack_attack!(rack_attack_class = ::Rack::Attack, **kwargs)
    RackAttack.configure!(rack_attack_class, **kwargs)
  end

  def self.sensitive_route_constraint
    SensitiveRouteConstraint
  end
end

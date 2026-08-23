# frozen_string_literal: true

module CoreDefense
  class SensitiveRouteConstraint
    def matches?(req)
      ScamPatterns.sensitive_request?(req)
    end

    def self.call(req)
      new.matches?(req)
    end
  end
end

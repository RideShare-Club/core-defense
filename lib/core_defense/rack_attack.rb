# frozen_string_literal: true

module CoreDefense
  module RackAttack
    def self.configure!(rack_attack_class = ::Rack::Attack, throttle_limit: 300, throttle_period: 5.minutes)
      # Store patterns on Rack::Attack for backward compatibility
      rack_attack_class.const_set(:SCAMMY_PATH_PATTERNS, ScamPatterns::PATH_PATTERNS) unless rack_attack_class.const_defined?(:SCAMMY_PATH_PATTERNS)

      is_dev_or_test = defined?(Rails) && (Rails.env.development? || Rails.env.test?)

      if is_dev_or_test
        # Development tunnels and test suites share IPs
        rack_attack_class.throttle("req/ip", limit: 1_000_000, period: 5.minutes) { |req| req.ip }
      else
        if defined?(Rails) && Rails.respond_to?(:cache) && Rails.cache
          rack_attack_class.cache.store = Rails.cache
        end

        rack_attack_class.throttle("req/ip", limit: throttle_limit, period: throttle_period) do |req|
          req.ip
        end

        rack_attack_class.throttled_responder = lambda do |_request|
          [
            429,
            { "Content-Type" => "text/plain" },
            ["Throttled by Rack::Attack. Retry later.\n"]
          ]
        end
      end

      # Blocklist scammy path and query string requests
      rack_attack_class.blocklist("scammy-requests") do |req|
        next true if ScamPatterns.scammy_path?(req.path)
        next true if ScamPatterns.scammy_query_string?(req.query_string)

        false
      end

      # Notifications subscriber for logging
      if defined?(ActiveSupport::Notifications)
        ActiveSupport::Notifications.subscribe("rack_attack.matched") do |_name, _start, _finish, _request_id, payload|
          req = payload[:request]
          if payload[:matched] == "scammy-requests"
            if defined?(Rails) && Rails.logger
              Rails.logger.warn "[Rack::Attack][Blocklist] Blocked probe from #{req.ip}: #{req.request_method} #{req.path}"
            end
          elsif payload[:match_type] == :throttle
            if defined?(Rails) && Rails.logger
              Rails.logger.warn "[Rack::Attack][Throttle] #{payload[:matched]} from #{req.ip}: #{req.request_method} #{req.fullpath}"
            end
          end
        end
      end
    end
  end
end

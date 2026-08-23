# frozen_string_literal: true

module CoreDefense
  module ScamPatterns
    # Common scanner probes, CMS exploit paths, and sensitive system extensions
    PATH_PATTERNS = [
      %r{(?:\A|/)wp-(?:admin|login|config|content|includes)(?:/|\z)}i,
      /xmlrpc\.php/i,
      /setup-config/i,
      %r{(?:\A|/)cgi-bin(?:/|\z)}i,
      /\.(php[0-9]?|phtml|aspx?|jsp|cgi|pl|py|sh|exe|dll)\z/i,
      /\.(env|aws|git|svn|htaccess|htpasswd|bash_history|DS_Store|docker|kube|ssh|pem|key|crt|csr|sql|db|sqlite|sqlite3|bak|old|swp|temp|config|ini|conf|log|tar|gz|zip|rar|7z)\z/i,
      /composer\.(json|lock)\z/i,
      /package(-lock)?\.json\z/i,
      /database\.yml\z/i,
      /config\.json\z/i,
      %r{(?:\A|/)(?:phpmyadmin|pma|myadmin|adminer|actuator|telescope|horizon|swagger|openapi|graphql|eval-stdin|solr|geoserver|fluidd|mollie|boaform|remote|napi|vendor|storage|shell|cmd|webui)(?:/|\z)}i
    ].freeze

    # Extensions that are sensitive or shouldn't be publicly served as static probes
    SENSITIVE_EXTENSIONS_REGEX = /\.(env|aws|git|svn|htaccess|htpasswd|bash_history|DS_Store|docker|kube|ssh|pem|key|crt|csr|sql|db|sqlite|sqlite3|bak|old|swp|temp|config|ini|conf|log|tar|gz|zip|rar|7z|yml|yaml|json)$/i

    # Sensitive path keywords often probed by bots
    SENSITIVE_KEYWORDS_REGEX = /(wp-admin|wp-login|wp-includes|wp-content|xmlrpc|cgi-bin|setup-config|phpmyadmin|pma|myadmin|adminer|actuator|autodiscover|console|remote|napi|vendor|storage|telescope|horizon|swagger|openapi|graphql|eval-stdin|solr|geoserver|fluidd|mollie|boaform)/i

    # Exempt path prefixes (like Rails engine assets and ActionCable)
    EXEMPT_PREFIXES = ["/rails/", "/cable/"].freeze

    def self.scammy_path?(path)
      return false if path.nil?
      PATH_PATTERNS.any? { |pattern| path.match?(pattern) }
    end

    def self.scammy_query_string?(qs)
      return false if qs.nil? || qs.empty?

      qs.include?("auto_prepend_file") ||
        qs.include?("xampp") ||
        qs.include?("htdocs") ||
        (qs.match?(/[^\x00-\x7F]/) rescue false)
    end

    def self.sensitive_request?(req)
      path = req.respond_to?(:path) ? req.path : req.to_s
      return false if EXEMPT_PREFIXES.any? { |prefix| path.start_with?(prefix) }

      path.match?(SENSITIVE_EXTENSIONS_REGEX) || path.match?(SENSITIVE_KEYWORDS_REGEX)
    end
  end
end

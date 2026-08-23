# CoreDefense

Shared security rules, scanner probe defense, `Rack::Attack` blocklists, and controller format protection across TripShare / RideBuddy apps.

## Features

- **Centralized Scam & Probe Patterns**: Blocking WordPress probes, phpMyAdmin, `.env`, `.sql`, web shells, `.php`, and config dumps.
- **Rack::Attack Configuration**: Single method setup (`CoreDefense.configure_rack_attack!`) with throttles, query string injection filters, and notification logging.
- **Route Constraints**: `CoreDefense.sensitive_route_constraint` for blocking sensitive files in Rails routing.
- **Format Protection**: Automatically handles `ActionController::UnknownFormat` via Railtie, returning HTTP 406 Not Acceptable.

## Installation

In your Gemfile:

```ruby
gem "core-defense", path: "../core-defense" # or github: "RideShare-Club/core-defense"
```

## Usage

### 1. `Rack::Attack` (`config/initializers/rack_attack.rb`)
```ruby
CoreDefense.configure_rack_attack!
```

### 2. Routes (`config/routes.rb`)
```ruby
match "*path", to: "application#block_sensitive", via: :all, constraints: CoreDefense.sensitive_route_constraint
```

### 3. Controller Error Handling
`CoreDefense::Railtie` automatically includes format error handling into `ActionController::Base` on boot.

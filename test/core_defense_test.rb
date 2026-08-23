# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/core_defense"

class CoreDefenseTest < Minitest::Test
  def test_version
    refute_nil CoreDefense::VERSION
  end

  def test_scammy_path_detection
    assert CoreDefense::ScamPatterns.scammy_path?("/wp-admin/index.php")
    assert CoreDefense::ScamPatterns.scammy_path?("/xmlrpc.php")
    assert CoreDefense::ScamPatterns.scammy_path?("/.env")
    assert CoreDefense::ScamPatterns.scammy_path?("/config/database.yml")
    assert CoreDefense::ScamPatterns.scammy_path?("/phpmyadmin/setup")
    assert CoreDefense::ScamPatterns.scammy_path?("/storage/backup.sql")

    refute CoreDefense::ScamPatterns.scammy_path?("/trips")
    refute CoreDefense::ScamPatterns.scammy_path?("/t/summer2025")
    refute CoreDefense::ScamPatterns.scammy_path?("/settings")
  end

  def test_scammy_query_string_detection
    assert CoreDefense::ScamPatterns.scammy_query_string?("auto_prepend_file=c:\\xampp\\htdocs")
    assert CoreDefense::ScamPatterns.scammy_query_string?("test=xampp")

    refute CoreDefense::ScamPatterns.scammy_query_string?("trip_code=summer2025&tab=rides")
    refute CoreDefense::ScamPatterns.scammy_query_string?("")
    refute CoreDefense::ScamPatterns.scammy_query_string?(nil)
  end

  def test_sensitive_request_constraint
    req_env = Struct.new(:path).new("/.env")
    assert CoreDefense::SensitiveRouteConstraint.call(req_env)

    req_sql = Struct.new(:path).new("/dump.sql")
    assert CoreDefense::SensitiveRouteConstraint.call(req_sql)

    req_rails = Struct.new(:path).new("/rails/active_storage/blobs/test.json")
    refute CoreDefense::SensitiveRouteConstraint.call(req_rails)

    req_normal = Struct.new(:path).new("/settings")
    refute CoreDefense::SensitiveRouteConstraint.call(req_normal)
  end
end

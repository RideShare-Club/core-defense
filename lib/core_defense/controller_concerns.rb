# frozen_string_literal: true

module CoreDefense
  module ControllerConcerns
    def self.included(base)
      base.class_eval do
        rescue_from ActionController::UnknownFormat, with: :handle_core_defense_unknown_format
      end
    end

    private

    def handle_core_defense_unknown_format
      head :not_acceptable
    end
  end
end

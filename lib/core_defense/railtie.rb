# frozen_string_literal: true

module CoreDefense
  class Railtie < ::Rails::Railtie
    initializer "core_defense.action_controller" do
      ActiveSupport.on_load(:action_controller_base) do
        include CoreDefense::ControllerConcerns
      end
    end
  end
end

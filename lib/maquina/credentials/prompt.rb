# frozen_string_literal: true

module Maquina
  class Credentials
    # Questions on stderr, answers from stdin. End of input counts as no.
    module Prompt
      private

      def confirm(question, default: true)
        loop do
          case ask("#{question} #{default ? "[Y/n]" : "[y/N]"} ")
          when "" then return default
          when "y", "yes" then return true
          when nil, "n", "no" then return false
          end
        end
      end

      def ask(prompt)
        @stderr.print prompt
        @stdin.gets&.strip&.downcase
      end

      def display(path)
        ShellProfile.display(path)
      end
    end
  end
end

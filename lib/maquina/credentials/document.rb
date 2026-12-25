# frozen_string_literal: true

module Maquina
  class Credentials
    # The decrypted YAML text. Changes touch only the lines of the key involved,
    # so comments and layout survive. Every change is parsed and compared with
    # the intended result; when a line edit does not produce it, the whole
    # document is written again without comments.
    class Document
      attr_reader :text, :data

      def initialize(text = "")
        @text = text.dup.force_encoding(Encoding::UTF_8)
        @data = @text.strip.empty? ? {} : Credentials.parse_yaml(@text)
        @comments_lost = false
        raise ArgumentError, "Credentials must be a YAML hash" unless @data.is_a?(Hash)
      end

      def comments_lost?
        @comments_lost
      end

      # keys is the path as an array, such as ["database", "password"].
      def set(keys, value)
        change(assign(data, keys, value)) { set_text(keys, value) }
      end

      # Also removes the groups that the deletion leaves empty.
      def delete(keys)
        keys = keys[0..-2] while keys.size > 1 && data.dig(*keys[0..-2]).size == 1
        change(remove(data, keys)) { delete_text(keys) }
      end

      def merge(hash, prefix = [])
        hash.each do |key, value|
          path = prefix + [key]
          if value.is_a?(Hash) && data.dig(*path).is_a?(Hash)
            merge(value, path)
          else
            set(path, value)
          end
        end
      end

      private

      def change(new_data)
        rewritten = Credentials.dump(new_data)
        expected = Credentials.parse_yaml(rewritten)
        edited = yield

        unless edited && parses_to?(edited, expected)
          @comments_lost ||= text.match?(/(?:^|\s)#/)
          edited = rewritten
        end

        @text = edited
        @data = expected
      end

      def parses_to?(yaml, expected)
        Credentials.parse_yaml(yaml) == expected
      rescue Psych::Exception
        false
      end

      def assign(hash, keys, value)
        key, *rest = keys
        return hash.merge(key => value) if rest.empty?

        child = hash[key].is_a?(Hash) ? hash[key] : {}
        hash.merge(key => assign(child, rest, value))
      end

      def remove(hash, keys)
        key, *rest = keys
        return hash.except(key) if rest.empty?

        hash.merge(key => remove(hash[key], rest))
      end

      # The text with one entry replaced or added, or nil if it has a layout
      # that cannot be edited by lines.
      def set_text(keys, value)
        lines = text_lines
        mapping, entry, rest = locate(keys)
        return if mapping&.style == Psych::Nodes::Mapping::FLOW

        value = rest.drop(1).reverse.inject(value) { |inner, key| {key => inner} }
        indent = mapping ? mapping.children.first.start_column : 0
        snippet = entry_lines(rest.first, value, indent)

        if entry
          first, last = line_range(entry)
          if first == last && snippet.size == 1
            comment = lines[last][entry.last.end_column..].to_s[/\A\s+#.*/]
            snippet = ["#{snippet.first.chomp}#{comment}\n"]
          end
          lines[first..last] = snippet
        else
          position = mapping ? last_line(mapping) + 1 : lines.size
          lines.insert(position, *snippet)
        end

        lines.join
      end

      def delete_text(keys)
        mapping, entry, rest = locate(keys)
        return if entry.nil? || rest.size > 1 || mapping.style == Psych::Nodes::Mapping::FLOW

        lines = text_lines
        first, last = line_range(entry)
        lines.slice!(first..last)
        lines.join
      end

      # Walks down as many keys as exist. Returns the deepest mapping, its
      # [key, value] nodes for the next key (nil if absent), and the keys left.
      def locate(keys)
        mapping = YAML.parse_stream(text).children.first&.children&.first
        return [nil, nil, keys] unless mapping.is_a?(Psych::Nodes::Mapping)

        loop do
          entry = mapping.children.each_slice(2).to_a.reverse.find { |key, _| key.value == keys.first }
          child = entry&.last
          return [mapping, entry, keys] if keys.size == 1 || !child.is_a?(Psych::Nodes::Mapping) || child.children.empty?

          mapping = child
          keys = keys.drop(1)
        end
      end

      def text_lines
        lines = text.lines
        lines[-1] = "#{lines[-1]}\n" if lines.any? && !lines[-1].end_with?("\n")
        lines
      end

      def entry_lines(key, value, indent)
        yaml = Credentials.dump({key => value}).delete_prefix("---\n")
        yaml.lines.map { |line| (line == "\n") ? line : "#{" " * indent}#{line}" }
      end

      def line_range(entry)
        [entry.first.start_line, last_line(entry.last)]
      end

      # Block collections report an end past the comments that follow them, so
      # look at their last child instead.
      def last_line(node)
        flow = node.respond_to?(:style) && node.style == Psych::Nodes::Mapping::FLOW
        if !node.is_a?(Psych::Nodes::Scalar) && !flow && node.children&.any?
          last_line(node.children.last)
        elsif node.end_column.zero? && node.end_line > node.start_line
          node.end_line - 1
        else
          node.end_line
        end
      end
    end
  end
end

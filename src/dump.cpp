#include "dump.hpp"

#include <format>
#include <string>

namespace browser {

namespace {

	auto dump_node(session &s, std::string dn, std::string label, int depth, std::ostream &out, std::ostream &err)
	  -> task<bool>
	{
		const std::string indent(static_cast<std::size_t>(depth) * 2, ' ');
		out << indent << label << '\n';
		auto e = co_await s.read(dn);
		if (!e) {
			err << dn << ": " << explain(e.error()).summary << '\n';
			co_return false;
		}
		if (const auto *classes = e->user.find("objectClass")) {
			for (const auto &c : *classes) {
				out << indent << "    objectClass: " << c << '\n';
			}
		}
		for (const auto &row : attribute_rows(e->user)) {
			out << indent << "    " << row.name << (row.binary ? ":: " : ": ") << row.value << '\n';
		}
		auto children = co_await s.children(dn);
		if (!children) {
			err << dn << ": " << explain(children.error()).summary << '\n';
			co_return false;
		}
		dit_tree sorted;
		sorted.reset({ dn });
		sorted.set_children(dn, std::move(*children));
		for (const auto &row : sorted.rows()) {
			if (row.depth == 1 && !co_await dump_node(s, row.dn, row.label, depth + 1, out, err)) {
				co_return false;
			}
		}
		co_return true;
	}

}// namespace

auto dump(const connect_params &p, std::ostream &out, std::ostream &err) -> int
{
	return runtime().block_on([&]() -> task<int> {
		auto s = co_await session::open(p);
		if (!s) {
			err << explain(s.error()).summary << '\n';
			co_return 1;
		}
		for (const auto &root : s->roots()) {
			if (!co_await dump_node(*s, root, root.empty() ? rdn_label(root) : root, 0, out, err)) {
				co_return 1;
			}
		}
		s->close();
		co_return 0;
	});
}

}// namespace browser

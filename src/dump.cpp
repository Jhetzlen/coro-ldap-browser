#include "dump.hpp"

#include <format>
#include <string>

namespace browser {

namespace {

	auto dump_node(session &s,
	  const std::string &dn,
	  const std::string &label,
	  int depth,
	  std::ostream &out,
	  std::ostream &err) -> bool
	{
		const std::string indent(static_cast<std::size_t>(depth) * 2, ' ');
		out << indent << label << '\n';
		auto e = s.read(dn);
		if (!e) {
			err << dn << ": " << explain(e.error()).summary << '\n';
			return false;
		}
		if (const auto *classes = e->user.find("objectClass")) {
			for (const auto &c : *classes) {
				out << indent << "    objectClass: " << c << '\n';
			}
		}
		for (const auto &row : attribute_rows(e->user)) {
			out << indent << "    " << row.name << (row.binary ? ":: " : ": ") << row.value << '\n';
		}
		auto children = s.children(dn);
		if (!children) {
			err << dn << ": " << explain(children.error()).summary << '\n';
			return false;
		}
		dit_tree sorted;
		sorted.reset({ dn });
		sorted.set_children(dn, std::move(*children));
		for (const auto &row : sorted.rows()) {
			if (row.depth == 1 && !dump_node(s, row.dn, row.label, depth + 1, out, err)) {
				return false;
			}
		}
		return true;
	}

}// namespace

auto dump(const connect_params &p, std::ostream &out, std::ostream &err) -> int
{
	auto s = session::open(p);
	if (!s) {
		err << explain(s.error()).summary << '\n';
		return 1;
	}
	for (const auto &root : s->roots()) {
		if (!dump_node(*s, root, root.empty() ? rdn_label(root) : root, 0, out, err)) {
			return 1;
		}
	}
	s->close();
	return 0;
}

}// namespace browser

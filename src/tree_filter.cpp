#include "tree_filter.hpp"

#include "jhetz/ldap/dn.hpp"

#include <algorithm>
#include <iterator>
#include <utility>

namespace browser {

namespace {

	// The number of RDNs; 0 for the empty DN or one that does not parse.
	auto rdn_count(std::string_view dn) -> std::size_t
	{
		auto parsed = ldap::dn::parse(dn);
		return parsed ? parsed->rdns().size() : 0;
	}

}// namespace

void filtered_tree::reset(const std::vector<std::string> &roots)
{
	clear();
	roots_ = roots;
}

void filtered_tree::clear()
{
	top_.clear();
	index_.clear();
	matches_ = 0;
}

auto filtered_tree::lookup(std::string_view dn) const -> node *
{
	const auto it = index_.find(dn_key(dn));
	return it == index_.end() ? nullptr : it->second;
}

auto filtered_tree::child(node *parent, const std::string &dn, bool root, bool &made) -> node *
{
	auto key = dn_key(dn);
	if (const auto it = index_.find(key); it != index_.end()) {
		made = false;
		return it->second;
	}
	made = true;
	auto fresh = std::make_unique<node>(node{
	  .dn = dn,
	  .label = parent == nullptr ? (dn.empty() ? rdn_label(dn) : dn) : rdn_label(dn),
	  .kind = kind_of_dn(dn),
	  .guessed = !root,
	});
	node *n = fresh.get();
	index_.emplace(std::move(key), n);
	if (parent != nullptr) {
		const auto at = std::ranges::upper_bound(
		  parent->children, n->label, {}, [](const auto &c) -> const std::string & { return c->label; });
		parent->children.insert(at, std::move(fresh));
		return n;
	}
	// Roots in their order, then the entries under none of them.
	const auto rank = [this](const node &x) {
		const auto r = std::ranges::find_if(roots_, [&x](const std::string &d) { return same_dn(d, x.dn); });
		return static_cast<std::size_t>(r - roots_.begin());
	};
	const std::size_t mine = rank(*n);
	const auto at = std::ranges::find_if(top_, [&](const auto &t) { return rank(*t) > mine; });
	top_.insert(at, std::move(fresh));
	return n;
}

auto filtered_tree::add(std::span<const filter_match> matches, const dit_tree *full, std::size_t max_unknown)
  -> std::vector<std::string>
{
	std::vector<std::size_t> root_depth;
	root_depth.reserve(roots_.size());
	for (const auto &r : roots_) {
		root_depth.push_back(rdn_count(r));
	}
	std::vector<node *> fresh;// ancestors made now
	for (const auto &m : matches) {
		if (const node *seen = lookup(m.dn); seen != nullptr && seen->match) {
			continue;
		}
		// The deepest root above it.
		std::optional<std::size_t> root;
		for (std::size_t i = 0; i < roots_.size(); ++i) {
			if ((!root || root_depth[i] > root_depth[*root]) && dn_within(m.dn, roots_[i])) {
				root = i;
			}
		}
		// The DN, then its ancestors below the root (or up to the top).
		std::vector<std::string> path{ m.dn };
		if (auto parsed = ldap::dn::parse(m.dn); parsed && !(root && same_dn(m.dn, roots_[*root]))) {
			for (ldap::dn d = parsed->parent(); !d.empty(); d = d.parent()) {
				std::string text(d.to_string());
				if (root && same_dn(text, roots_[*root])) {
					break;
				}
				path.push_back(std::move(text));
			}
		} else if (root) {
			path.clear();// the root itself
		}
		node *parent = nullptr;
		bool made = false;
		if (root) {
			parent = child(nullptr, roots_[*root], true, made);
		}
		for (auto it = path.rbegin(); it != path.rend(); ++it) {
			if (parent != nullptr) {
				parent->expanded = true;
			}
			node *n = child(parent, *it, false, made);
			if (made && it != std::prev(path.rend())) {
				fresh.push_back(n);
			}
			parent = n;
		}
		node *hit = parent;
		if (hit == nullptr) {
			continue;
		}
		hit->match = true;
		hit->kind = m.kind;
		hit->guessed = false;
		++matches_;
	}
	std::erase_if(fresh, [](const node *n) { return n->match; });
	if (full != nullptr && !fresh.empty()) {
		std::vector<std::string> dns;
		dns.reserve(fresh.size());
		for (const node *n : fresh) {
			dns.push_back(n->dn);
		}
		const auto known = full->known(dns);
		for (std::size_t i = 0; i < fresh.size(); ++i) {
			if (known[i]) {
				fresh[i]->dn = known[i]->dn;
				fresh[i]->label = rdn_label(fresh[i]->dn);
				fresh[i]->kind = known[i]->kind;
				fresh[i]->guessed = false;
			}
		}
	}
	std::vector<std::string> unknown;
	for (const node *n : fresh) {
		if (n->guessed && unknown.size() < max_unknown) {
			unknown.push_back(n->dn);
		}
	}
	return unknown;
}

void filtered_tree::set_kind(std::string_view dn, entry_kind kind)
{
	if (node *n = lookup(dn); n != nullptr && !n->match) {
		n->kind = kind;
		n->guessed = false;
	}
}

auto filtered_tree::toggle(std::string_view dn) -> toggle_result
{
	node *n = lookup(dn);
	if (n == nullptr || n->children.empty()) {
		return toggle_result::none;
	}
	n->expanded = !n->expanded;
	return n->expanded ? toggle_result::expanded : toggle_result::collapsed;
}

auto filtered_tree::find(std::string_view dn) const -> std::optional<std::string>
{
	const node *n = lookup(dn);
	return n != nullptr ? std::optional<std::string>(n->dn) : std::nullopt;
}

void filtered_tree::flatten(const node &n, int depth, std::vector<tree_row> &out)
{
	const bool open = n.expanded && !n.children.empty();
	out.push_back({
	  .dn = n.dn,
	  .label = n.label,
	  .depth = depth,
	  .kind = n.kind,
	  .expandable = !n.children.empty(),
	  .expanded = open,
	  .match = n.match,
	});
	if (open) {
		for (const auto &c : n.children) {
			flatten(*c, depth + 1, out);
		}
	}
}

auto filtered_tree::rows() const -> std::vector<tree_row>
{
	std::vector<tree_row> out;
	for (const auto &t : top_) {
		flatten(*t, 0, out);
	}
	return out;
}

}// namespace browser

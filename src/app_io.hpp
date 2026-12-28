// LDIF and CSV export, LDIF import.
#pragma once

#include "app_page.hpp"

namespace browser {

class ldif_dialogs : public app_page
{
  public:
	explicit ldif_dialogs(app &a) : app_page(a) {}
	// Reloads the loaded tree nodes that hold `dns`, and the entry shown if it is one.
	void refresh_after(const std::shared_ptr<tab> &t, const std::vector<std::string> &dns);
	void connect_callbacks();
	void prepare_export(const tab &t, const std::string &dn, bool subtree);
	// The file read, and the import running, are nobody's any more.
	void forget_import();

  private:
	void run_export(const std::shared_ptr<tab> &t);
	void export_rest(const std::shared_ptr<tab> &t);
	void load_rest(const std::shared_ptr<tab> &t, const std::stop_token &stop, int op);
	void read_import(const std::shared_ptr<tab> &t);
	void run_import(const std::shared_ptr<tab> &t, bool dry);

	// The import dialog: the records read, one row each.
	std::vector<ldif_record> import_records_{};
	std::shared_ptr<slint::VectorModel<ImportRow>> import_model_ = std::make_shared<slint::VectorModel<ImportRow>>();
	int import_generation_ = 0;
};

}// namespace browser

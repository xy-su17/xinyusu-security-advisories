#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <archive.h>
#include <archive_entry.h>

static ssize_t write_cb(struct archive *a, void *cd, const void *buf, size_t n)
{
	(void)a; (void)cd; (void)buf;
	return (ssize_t)n;
}

static void emit_1(struct archive *a)
{
	struct archive_entry *e;
	int rc;

	e = archive_entry_new();
	if (e == NULL)
		return;
	archive_entry_copy_pathname(e, "nnnnnnabaannng/acck.dfkfab.adg.....hhhhhhhhdhhhhhhhhhhhhf.be.n.......ocefpkjcfb.i..me..mnmj..acfbinnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnb....eeplebjbj.bdgaibb.......kefjgnelnlcabaajeaabcke..hiiibnnnnnnnnnnlnnnpnnnnnnnnnnn");
	archive_entry_set_mode(e, S_IFLNK | 06415);
	archive_entry_set_uid(e, 218959117);
	archive_entry_set_gid(e, 218959117);
	archive_entry_set_nlink(e, 2);
	archive_entry_set_mtime(e, (time_t)4294967296, 218959117);
	archive_entry_set_size(e, 13);
	archive_entry_copy_symlink(e, "\015\015\015\301\377\260ghijklmd5T3/\223;\346\024\360\001\030\011QaAYte as\223;\346\024\360\001\030\011QaAYte as\015");
	archive_entry_copy_hardlink(e, "\015\015\015\015\015\015\015\015\015\015\015\015\301\377");
	archive_entry_xattr_add_entry(e, "a", "", 0);
	archive_entry_xattr_add_entry(e, "a", "d", 1);
	archive_entry_sparse_add_entry(e, 208787, 398576);
	archive_entry_sparse_add_entry(e, 526673, 88436);
	archive_entry_acl_add_entry(e, ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
	    59, ARCHIVE_ENTRY_ACL_GROUP, 20, "s\223");

	rc = archive_write_header(a, e);
	archive_entry_free(e);
	if (rc == ARCHIVE_OK) {
		char data[48];
		int k;
		for (k = 0; k < 48; k++)
			data[k] = (char)(k ^ 0x5a);
		archive_write_data(a, data, 48);
	}
}

static void emit_2(struct archive *a)
{
	struct archive_entry *e;

	e = archive_entry_new();
	if (e == NULL)
		return;
	archive_entry_copy_pathname(e, "nnnnnnabaannng/jbj.baohkoagchocai.ecafekiabcabdfkdkohppppppppenjpfdnnnp...afddgaibbeadlebjbj.baohkoagchpppppppppihpjfkgkbee.mn.deea.dplb.ffjif.ebab.aohkoagchocai.ecafeekiabcabdfkdkohpppppplebjb.acck.dfkfab.adgcla.ece.dca.ho");
	archive_entry_set_mode(e, S_IFBLK | 04507);
	archive_entry_set_uid(e, 2850701269);
	archive_entry_set_gid(e, 2077818170);
	archive_entry_set_nlink(e, 3);
	archive_entry_set_mtime(e, (time_t)4294967295, 863198797);
	archive_entry_set_size(e, 16);
	archive_entry_copy_hardlink(e, "{\343S\256Y\226\203T\310Q\307$\317\035\004}\204MSCpubhi\266klmnopa");
	archive_entry_xattr_add_entry(e, "gggggggg", "gggg\305\343ggggggggggggggggggggggggeed\002", 34);

	archive_write_header(a, e);
	archive_entry_free(e);
}

static void emit_3(struct archive *a)
{
	struct archive_entry *e;
	int rc;

	e = archive_entry_new();
	if (e == NULL)
		return;
	archive_entry_copy_pathname(e, "nnnnnnabaannng/.....aefjgnelnlcabaajeaabcke..hiiibnnnnnnnnnnlnnnpnnnnnnnnnnnnnnnnnnnnnnnnp...afddgaibbeadlebjbj.......ocefpkjcfb.i..me..mnmj.");
	archive_entry_set_mode(e, S_IFCHR | 03442);
	archive_entry_set_uid(e, 148183105);
	archive_entry_set_gid(e, 675844365);
	archive_entry_set_nlink(e, 2);
	archive_entry_set_mtime(e, (time_t)4294967296, 218959117);
	archive_entry_set_size(e, 13);
	archive_entry_copy_hardlink(e, "\015\015\015\015\015\015\015\015\015\015\015[\015\015");
	archive_entry_xattr_add_entry(e, "\015\015\015\277\015\015\015\015\015\015\015\015\015\015", "\015\015\015\015\015\015\015\015\015\015\015\015\015\015", 14);
	archive_entry_sparse_add_entry(e, 855309, 855309);

	rc = archive_write_header(a, e);
	archive_entry_free(e);
	if (rc == ARCHIVE_OK) {
		char data[13];
		int k;
		for (k = 0; k < 13; k++)
			data[k] = (char)(k ^ 0x5a);
		archive_write_data(a, data, 13);
	}
}

static void emit_4(struct archive *a)
{
	struct archive_entry *e;
	int rc;

	e = archive_entry_new();
	if (e == NULL)
		return;
	archive_entry_copy_pathname(e, "nnnnnnabaannng/nnnnnp...afddgaibbeadlebjbj.bnnnnnnnb....eeplebjbj.bdgaibbea.dplb.ffjif.ebab.hpae.mn.defedepgkpppppppfgibeepnnb....eeplebjbj.bdgaibbea.dplb.ffjippppppppaknjgeohjpfdabcabd.baohkoagchocai.nc.dplb.ffjif.ebab.hp");
	archive_entry_set_mode(e, S_IFREG | 05124);
	archive_entry_set_uid(e, 1751457900);
	archive_entry_set_gid(e, 1634558468);
	archive_entry_set_nlink(e, 3);
	archive_entry_set_mtime(e, (time_t)255, 17068901);
	archive_entry_set_size(e, 100);
	archive_entry_copy_hardlink(e, "\003\023d*\237^\366\347J\377\377");

	rc = archive_write_header(a, e);
	archive_entry_free(e);
	if (rc == ARCHIVE_OK) {
		char data[63];
		int k;
		for (k = 0; k < 63; k++)
			data[k] = (char)(k ^ 0x5a);
		archive_write_data(a, data, 63);
	}
}

static void emit_5(struct archive *a)
{
	struct archive_entry *e;
	int rc;

	e = archive_entry_new();
	if (e == NULL)
		return;
	archive_entry_copy_pathname(e, "nnnnnnabaannng/pppfgi");
	archive_entry_set_mode(e, S_IFLNK | 02524);
	archive_entry_set_uid(e, 858721549);
	archive_entry_set_gid(e, 218959297);
	archive_entry_set_nlink(e, 1);
	archive_entry_set_mtime(e, (time_t)100, 894710575);
	archive_entry_set_size(e, 59);
	archive_entry_copy_symlink(e, "\024\360\001as\223;\346\024\360\001\030\011QaAYte\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015[\015\015\015\015\015\015\015\277\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\015\301\377\260cdefghid5T3/\223;\346\024\360\001\030\011QaAYte as\223;\346\024\360\001\030\011QaAYte as\015\015\015\015\015\015\015\015\015\015\015\301\377\260bcdefghd5T3/\223;\346\024\360\001\030\011QaAYte as\223;\346\024\360\001\030\011QaAYte as snow;\012And everywh~ere thaM tary weot0\012The lamb\004 \003\001\004seed\012\003\023d*\237^\366\347J\377\377\377\377\377\377\377\377\377\377\377\377\377\377\377UTF-89\301\377d5T3/\015\015\015\015\015\301\377\260fghijkld5T3/\223;\346\024\360\001\030\011QaAYte as\223;\346\024\360\001\030\011QaAYte as s\012The lamb\004 \003\001\004seee as\015\015\015\015\015\015\015\015\015\015\015\015\015\015\301\377\260lmnopabd5T3/\223;\346\024\360\001\030\011QaAYte as\223;\346\024\360\001\030\011QaAYte as snow;\012And everywh~ere thaM tary weot0\012The lamb\004 \003\001\004seed\012\003\023d*\237^\366\347J\377\377\377\377\377\377\377\377\377\377\377\377\377\377\377UTF-89\301\377d5T3/\015\015\015\015\015\301\377\260pabcdefd5T3/\223;\346\024\360\001\030\011QaAYte as\223;\346\024\360\001\030\011QaAYte as snow;\012And everywh\237\237\237\237\237\237\237\237\237\237\237\237\237\237\237\237\237\020\310\032\347\315\377\371\271V\025\304*^\366\347J9\301\377d5T3e lamb\004 \003\001\004ste as snow;\012And everywh~ere that Mary  snow;\012And everywh~ere thaM tary weot0t0\012The lamb\004 \003\001\004seed\012\003\023d*\237^\366\347J\377\377\377\377\377\377\377\377\377\377\377\377\377\377\377UTF-89\301\377d5T3/\015\015\015\015\015\301\377\260bcdefghd5T3/\223;\346\024\360\001\030\011QaAYte as\223;\346\024\360\001\030\011QaAYte\015\015\015\015\015\015\015\015\015\015\015\01");
	archive_entry_sparse_add_entry(e, 0, 100);
	archive_entry_sparse_add_entry(e, 275247, 779796);
	{ const char mm[] = "\030\011QaAYte ";
	  archive_entry_copy_mac_metadata(e, mm, sizeof(mm) - 1); }

	rc = archive_write_header(a, e);
	archive_entry_free(e);
	if (rc == ARCHIVE_OK) {
		char data[51];
		int k;
		for (k = 0; k < 51; k++)
			data[k] = (char)(k ^ 0x5a);
		archive_write_data(a, data, 51);
	}
}

static void emit_6(struct archive *a)
{
	struct archive_entry *e;

	e = archive_entry_new();
	if (e == NULL)
		return;
	archive_entry_copy_pathname(e, "nnnnnnabaannng/gaibbeadnn");
	archive_entry_set_mode(e, S_IFLNK | 06415);
	archive_entry_set_uid(e, 218959117);
	archive_entry_set_gid(e, 3254759424);
	archive_entry_set_nlink(e, 1);
	archive_entry_set_mtime(e, (time_t)0, 0);
	archive_entry_set_size(e, 53);
	archive_entry_copy_symlink(e, "abcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcdefghijklmnopa");
	{ const char mm[] = "";
	  archive_entry_copy_mac_metadata(e, mm, sizeof(mm) - 1); }
	archive_entry_acl_add_entry(e, ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
	    0, ARCHIVE_ENTRY_ACL_USER, 0, "a");

	archive_write_header(a, e);
	archive_entry_free(e);
}

int main(void)
{
	struct archive *a;

	a = archive_write_new();
	if (a == NULL)
		return 2;
	archive_write_set_format_iso9660(a);
	archive_write_add_filter_none(a);
	archive_write_set_option(a, "iso9660", "joliet", "long");
	archive_write_set_option(a, "iso9660", "!joliet", NULL);
	archive_write_set_option(a, "iso9660", "rockridge", "1");
	archive_write_set_option(a, "iso9660", "iso-level", "4");
	if (archive_write_open(a, NULL, NULL, write_cb, NULL) != ARCHIVE_OK) {
		fprintf(stderr, "open: %s\n", archive_error_string(a));
		return 2;
	}
	emit_1(a);
	emit_2(a);
	emit_3(a);
	emit_4(a);
	emit_5(a);
	emit_6(a);
	printf("headers done, calling archive_write_close() ...\n");
	fflush(stdout);
	archive_write_close(a);
	archive_write_free(a);
	printf("no crash (unexpected)\n");
	return 0;
}

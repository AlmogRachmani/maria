from db_manager import DatabaseManager

# tables of the old summer project
OLD_TABLES = ["decrypted_media", "media_menu"]


def drop_old_tables(db_manager):
    """DROP TABLE for all the old tables of the summer project."""
    tables = db_manager.show_tables()
    for table in OLD_TABLES:
        if table in tables:
            db_manager.delete_table(table)

    # "clients" exists in both projects - drop it only if it is the OLD one
    if "clients" in tables:
        columns = [row["Field"] for row in db_manager.describe_table("clients")]
        if "client_username_hash" not in columns:
            db_manager.delete_table("clients")


def create_all_tables(db_manager):
    """Create all necessary tables for the application."""
    drop_old_tables(db_manager)

    db_manager.create_table(
        "clients",
        """(
            client_username_hash VARCHAR(255),
            client_password_hash VARCHAR(255),
            client_id INT AUTO_INCREMENT PRIMARY KEY,
            client_ip VARCHAR(255),
            client_port INT,
            client_ddos_status BOOLEAN DEFAULT 0,
            client_total_files INT DEFAULT 0,
            client_total_alerts INT DEFAULT 0
        )"""
    )

    db_manager.create_table(
        "found_fishing_urls",
        """(
            found_fishing_url_id INT AUTO_INCREMENT PRIMARY KEY,
            found_fishing_urls_domain VARCHAR(255),
            found_fishing_urls_report_count INT DEFAULT 0
        )"""
    )

    db_manager.create_table(
        "fishing_alerts",
        """(
            fishing_alert_id INT AUTO_INCREMENT PRIMARY KEY,
            fishing_alert_client_id INT,
            fishing_alert_single_url VARCHAR(255),
            fishing_alert_pcap_file_id INT
        )"""
    )

    db_manager.create_table(
        "pcap_files",
        """(
            pcap_file_id INT AUTO_INCREMENT PRIMARY KEY,
            pcap_file_path VARCHAR(255),
            pcap_file_client_id INT,
            pcap_file_found_alerts INT DEFAULT 0
        )"""
    )


if __name__ == "__main__":
    db = DatabaseManager("localhost", "root", "almog151", "cyber_database")
    create_all_tables(db)
    print("Tables:", db.show_tables())

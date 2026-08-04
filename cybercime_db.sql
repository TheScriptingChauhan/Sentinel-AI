-- MySQL dump 10.13  Distrib 8.0.46, for Win64 (x86_64)
--
-- Host: localhost    Database: cybercrime_db
-- ------------------------------------------------------
-- Server version	8.0.46

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!50503 SET NAMES utf8 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;

--
-- Table structure for table `cases`
--

DROP TABLE IF EXISTS `cases`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `cases` (
  `case_id` int NOT NULL AUTO_INCREMENT,
  `case_name` varchar(100) DEFAULT NULL,
  `crime_type` varchar(50) DEFAULT NULL,
  `status` varchar(30) DEFAULT NULL,
  `created_date` date DEFAULT NULL,
  PRIMARY KEY (`case_id`)
) ENGINE=InnoDB AUTO_INCREMENT=2 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `cases`
--

LOCK TABLES `cases` WRITE;
/*!40000 ALTER TABLE `cases` DISABLE KEYS */;
INSERT INTO `cases` VALUES (1,'Fake SBI Phishing','Phishing','Open','2026-07-31');
/*!40000 ALTER TABLE `cases` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `chat_records`
--

DROP TABLE IF EXISTS `chat_records`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `chat_records` (
  `chat_id` int NOT NULL AUTO_INCREMENT,
  `case_id` int DEFAULT NULL,
  `sender` varchar(100) DEFAULT NULL,
  `receiver` varchar(100) DEFAULT NULL,
  `message` text,
  `chat_time` datetime DEFAULT NULL,
  PRIMARY KEY (`chat_id`),
  KEY `case_id` (`case_id`),
  CONSTRAINT `chat_records_ibfk_1` FOREIGN KEY (`case_id`) REFERENCES `cases` (`case_id`)
) ENGINE=InnoDB AUTO_INCREMENT=4 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `chat_records`
--

LOCK TABLES `chat_records` WRITE;
/*!40000 ALTER TABLE `chat_records` DISABLE KEYS */;
INSERT INTO `chat_records` VALUES (1,1,'Scammer','Hardik','Send your OTP immediately','2026-07-25 09:30:00'),(2,1,'Unknown','Amit','Click this link to claim reward','2026-07-26 11:15:00'),(3,1,'Fraudster','Rahul','Your bank account is blocked','2026-07-27 08:45:00');
/*!40000 ALTER TABLE `chat_records` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `evidence`
--

DROP TABLE IF EXISTS `evidence`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `evidence` (
  `evidence_id` int NOT NULL AUTO_INCREMENT,
  `case_id` int DEFAULT NULL,
  `evidence_type` varchar(50) DEFAULT NULL,
  `file_name` varchar(255) DEFAULT NULL,
  `sha256_hash` varchar(64) DEFAULT NULL,
  `upload_date` datetime DEFAULT NULL,
  PRIMARY KEY (`evidence_id`),
  KEY `case_id` (`case_id`),
  CONSTRAINT `evidence_ibfk_1` FOREIGN KEY (`case_id`) REFERENCES `cases` (`case_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `evidence`
--

LOCK TABLES `evidence` WRITE;
/*!40000 ALTER TABLE `evidence` DISABLE KEYS */;
/*!40000 ALTER TABLE `evidence` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `ip_logs`
--

DROP TABLE IF EXISTS `ip_logs`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `ip_logs` (
  `log_id` int NOT NULL AUTO_INCREMENT,
  `case_id` int DEFAULT NULL,
  `ip_address` varchar(50) DEFAULT NULL,
  `country` varchar(100) DEFAULT NULL,
  `activity` varchar(100) DEFAULT NULL,
  `log_time` datetime DEFAULT NULL,
  PRIMARY KEY (`log_id`),
  KEY `case_id` (`case_id`),
  CONSTRAINT `ip_logs_ibfk_1` FOREIGN KEY (`case_id`) REFERENCES `cases` (`case_id`)
) ENGINE=InnoDB AUTO_INCREMENT=10 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `ip_logs`
--

LOCK TABLES `ip_logs` WRITE;
/*!40000 ALTER TABLE `ip_logs` DISABLE KEYS */;
INSERT INTO `ip_logs` VALUES (7,1,'192.168.1.15','India','Failed Login','2026-07-25 10:30:00'),(8,1,'103.45.67.89','USA','Phishing Attempt','2026-07-26 09:15:00'),(9,1,'185.45.22.100','Russia','Failed Login','2026-07-27 23:40:00');
/*!40000 ALTER TABLE `ip_logs` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `phishing_emails`
--

DROP TABLE IF EXISTS `phishing_emails`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `phishing_emails` (
  `email_id` int NOT NULL AUTO_INCREMENT,
  `case_id` int DEFAULT NULL,
  `sender_email` varchar(255) DEFAULT NULL,
  `receiver_email` varchar(255) DEFAULT NULL,
  `subject` varchar(255) DEFAULT NULL,
  `message` text,
  `received_date` datetime DEFAULT NULL,
  PRIMARY KEY (`email_id`),
  KEY `case_id` (`case_id`),
  CONSTRAINT `phishing_emails_ibfk_1` FOREIGN KEY (`case_id`) REFERENCES `cases` (`case_id`)
) ENGINE=InnoDB AUTO_INCREMENT=19 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `phishing_emails`
--

LOCK TABLES `phishing_emails` WRITE;
/*!40000 ALTER TABLE `phishing_emails` DISABLE KEYS */;
INSERT INTO `phishing_emails` VALUES (16,1,'fake@sbi-bank.com','hardik@gmail.com','Account Blocked','Click here to verify your account','2026-07-25 00:00:00'),(17,1,'security@paytm-support.com','amit@gmail.com','KYC Update','Update your KYC immediately','2026-07-26 00:00:00'),(18,1,'lottery@winner.com','rahul@gmail.com','Congratulations','You have won 5 lakh rupees','2026-07-27 00:00:00');
/*!40000 ALTER TABLE `phishing_emails` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `suspicious_urls`
--

DROP TABLE IF EXISTS `suspicious_urls`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `suspicious_urls` (
  `url_id` int NOT NULL AUTO_INCREMENT,
  `case_id` int DEFAULT NULL,
  `url` text,
  `domain` varchar(255) DEFAULT NULL,
  `risk_level` varchar(20) DEFAULT NULL,
  `status` varchar(20) DEFAULT NULL,
  PRIMARY KEY (`url_id`),
  KEY `case_id` (`case_id`),
  CONSTRAINT `suspicious_urls_ibfk_1` FOREIGN KEY (`case_id`) REFERENCES `cases` (`case_id`)
) ENGINE=InnoDB AUTO_INCREMENT=6 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `suspicious_urls`
--

LOCK TABLES `suspicious_urls` WRITE;
/*!40000 ALTER TABLE `suspicious_urls` DISABLE KEYS */;
INSERT INTO `suspicious_urls` VALUES (3,1,'http://fake-sbi-login.com','sbi-login.com','High','Active'),(4,1,'http://free-lottery.xyz','lottery.xyz','High','Blocked'),(5,1,'http://secure-paytm-update.net','paytm-update.net','Medium','Blocked');
/*!40000 ALTER TABLE `suspicious_urls` ENABLE KEYS */;
UNLOCK TABLES;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

-- Dump completed on 2026-07-31 13:03:23

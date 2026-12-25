CREATE DATABASE IF NOT EXISTS usermanagment;
USE usermanagment;

CREATE TABLE IF NOT EXISTS users (
    id       CHAR(36)     NOT NULL PRIMARY KEY,
    email    VARCHAR(255) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    name     VARCHAR(255) NOT NULL,
    category INT          NOT NULL DEFAULT 0,
    dob      DATETIME     NOT NULL,
    bio      TEXT         NOT NULL,
    avatar   VARCHAR(255) NOT NULL DEFAULT ''
);

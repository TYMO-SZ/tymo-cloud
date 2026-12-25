-- 初始化业务库与向量库（仅首次初始化空数据目录时执行）
CREATE DATABASE ry_cloud;
CREATE DATABASE ry_config;
CREATE DATABASE tymo_kb;

\connect tymo_kb
CREATE EXTENSION IF NOT EXISTS vector;

\connect ry_cloud
CREATE EXTENSION IF NOT EXISTS vector;

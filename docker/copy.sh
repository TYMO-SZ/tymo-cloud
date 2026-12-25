#!/bin/sh

# 复制项目的文件到对应docker路径，便于一键生成镜像。
usage() {
	echo "Usage: sh copy.sh"
	exit 1
}


# copy sql
echo "begin copy sql "
cp ../sql/ry_20261117.sql ./mysql/db
cp ../sql/ry_config_20260918.sql ./mysql/db

# copy html
echo "begin copy html "
cp -r ../tymo-ui/dist/** ./nginx/html/dist


# copy jar
echo "begin copy tymo-gateway "
cp ../tymo-gateway/target/tymo-gateway.jar ./tymo/gateway/jar

echo "begin copy tymo-auth "
cp ../tymo-auth/target/tymo-auth.jar ./tymo/auth/jar

echo "begin copy tymo-visual "
cp ../tymo-visual/tymo-monitor/target/tymo-visual-monitor.jar  ./tymo/visual/monitor/jar

echo "begin copy tymo-modules-system "
cp ../tymo-modules/tymo-system/target/tymo-modules-system.jar ./tymo/modules/system/jar

echo "begin copy tymo-modules-file "
cp ../tymo-modules/tymo-file/target/tymo-modules-file.jar ./tymo/modules/file/jar

echo "begin copy tymo-modules-app "
cp ../tymo-modules/tymo-app/target/tymo-modules-app.jar ./tymo/modules/app/jar


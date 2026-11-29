# CVE-2026-138096 -- weison-tech/yii2-cms admin auto-login identity cookie.
#
# One container, one command: `docker run -itdP`. MariaDB and the application
# share the image so there is no compose file, no service name to resolve and no
# second container to wait on -- a lab that needs compose to start has not met
# the launch contract.
#
# PHP 7.4, not 8.x: upstream composer.lock resolves phpoffice/phpspreadsheet
# 1.10.0 (floor PHP 7.1), and 7.4 is the last 7.x.
#
# Upstream composer.lock cannot be used as-is:
#   - yiisoft/yii2-composer 2.0.7 declares composer-plugin-api ^1.0 and Composer
#     2 refuses it. Swapped for 2.0.11 (^1.0 | ^2.0), same series.
#   - fxp/composer-asset-plugin is abandoned and will not load under Composer 2,
#     so bower-asset/* resolve through asset-packagist.org instead.
# Every other package is pinned to the exact version in upstream composer.lock
# -- see composer.json here, generated from it.
#
# ---- stage 1: MariaDB runtime binaries only ----
# Installing mariadb-server on bullseye pulls 130 MB of build tooling, perl and
# client utilities. The server binary plus its shared libraries is ~35 MB, so
# the binaries are lifted out of the official image instead. This pins the
# database to 10.4, which is what the migrations were tested against.
FROM mariadb:10.4 AS mariadb
RUN set -eu; \
    mkdir -p /dbroot/bin /dbroot/lib /dbroot/share; \
    # mysql_install_db is a shell script that locates my_print_defaults and
    # resolveip under --basedir; it aborts without them.
    cp /usr/sbin/mysqld /dbroot/bin/; \
    cp -a /usr/bin/mysql /usr/bin/mysqladmin /usr/bin/mysql_install_db \
          /usr/bin/my_print_defaults /usr/bin/resolveip /dbroot/bin/; \
    cp -a /usr/lib/mysql /dbroot/lib/; \
    cp -a /usr/share/mysql /dbroot/share/; \
    # Shared libraries the binaries link against that are not already in the
    # php image. Copied by ldd rather than by package name so the transitive
    # set is complete -- the client tools pull libreadline and libncurses,
    # which mysqld alone does not need. Flattened to bare sonames in one
    # directory, because the source paths carry the build arch's triplet and
    # would not land anywhere ldconfig searches.
    mkdir -p /dbroot/solibs; \
    for b in /usr/sbin/mysqld /usr/bin/mysql /usr/bin/mysqladmin /usr/bin/my_print_defaults; do \
        for lib in $(ldd "$b" 2>/dev/null | grep -oE '/[^ ]+\.so[^ ]*'); do \
            cp -aL "$lib" /dbroot/solibs/$(basename "$lib"); \
        done; \
    done; \
    ls /dbroot/solibs

# ---- stage 2: the application ----
FROM php:7.4-apache

ARG CMS_COMMIT=64888f281cbf52e4cf3677da8509beaccc73d5b7

# bullseye is EOL for php:7.4 images and the live mirror has dropped pool files
# this build needs (libpng1.6 404s). archive.debian.org still has them.
RUN sed -i 's|deb.debian.org|archive.debian.org|g' /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update -qq \
 && apt-get install -y -qq --no-install-recommends \
      libpng-dev libjpeg62-turbo-dev libfreetype6-dev libzip-dev libonig-dev \
      unzip git libaio1 liblz4-1 libssl1.1 \
 && docker-php-ext-configure gd --with-freetype --with-jpeg \
 && docker-php-ext-install -j"$(nproc)" gd zip pdo_mysql \
 && a2enmod rewrite \
 && rm -rf /var/lib/apt/lists/*

# Application source at the exact commit the CVE's issue reference names
# (64888f28, the tip of master). .git is dropped so the image does not carry a
# second copy of everything.
RUN git clone https://github.com/weison-tech/yii2-cms.git /app \
 && cd /app && git checkout ${CMS_COMMIT} && rm -rf .git docs tools

# The pinned composer.json replaces the root one; upstream's is kept alongside
# for anyone who wants to diff the resolution.
COPY composer.json /app/composer.json.pinned
RUN cd /app \
 && cp composer.json composer.json.upstream \
 && cp composer.lock composer.lock.upstream \
 && cp composer.json.pinned composer.json \
 && rm -f composer.lock \
 && php -r "copy('https://getcomposer.org/download/2.2.25/composer.phar','/usr/local/bin/composer');" \
 && chmod +x /usr/local/bin/composer \
 && COMPOSER_ALLOW_SUPERUSER=1 composer config -g repo.packagist composer https://repo.packagist.org \
 && COMPOSER_ALLOW_SUPERUSER=1 composer install --no-interaction --no-progress --prefer-dist \
 && rm -f /usr/local/bin/composer

# protected/core/config/web.php ships with a hardcoded cookieValidationKey in
# the upstream commit -- the post-create-project hook that would regenerate it
# only substitutes an EMPTY value, and this one is populated, so it never fires.
# Left as upstream has it on purpose: that key being static and published is
# what makes a forged identity cookie possible in the first place.

COPY --from=mariadb /dbroot/ /usr/local/mariadb/
RUN set -eu; \
    cp -a /usr/local/mariadb/solibs/. /usr/local/lib/ && ldconfig; \
    ln -sf /usr/local/mariadb/bin/mysqld /usr/sbin/mysqld; \
    ln -sf /usr/local/mariadb/bin/mysql /usr/bin/mysql; \
    ln -sf /usr/local/mariadb/bin/mysqladmin /usr/bin/mysqladmin; \
    ln -sf /usr/local/mariadb/bin/mysql_install_db /usr/bin/mysql_install_db; \
    ln -sf /usr/local/mariadb/bin/my_print_defaults /usr/bin/my_print_defaults; \
    ln -sf /usr/local/mariadb/bin/resolveip /usr/bin/resolveip; \
    ldconfig 2>/dev/null || true

RUN mkdir -p /app/assets /app/protected/runtime /app/uploads /run/mysqld /var/lib/mysql \
 && chown -R www-data:www-data /app/assets /app/protected/runtime /app/uploads /run/mysqld \
 && chmod -R 0777 /app/assets /app/protected/runtime /app/uploads

COPY apache-app.conf /etc/apache2/sites-available/000-default.conf
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

WORKDIR /app
EXPOSE 80
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["apache2-foreground"]

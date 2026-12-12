idf_component_register(SRCS "app_main.cpp" "ble.cpp" "web.cpp"
                       INCLUDE_DIRS "."
                       EMBED_TXTFILES "www/index.html"
                       REQUIRES bt nvs_flash esp_driver_gpio app_update mbedtls esp_timer esp_wifi esp_netif esp_http_server esp_event lwip json)
target_compile_definitions(${COMPONENT_LIB} PRIVATE SSK_VERSION="${PROJECT_VER}")

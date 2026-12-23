# Migration from 2.3.x to 2.4.0

This guide contains instructions for migration from PowerAuth Server version `2.3.x` to version `2.4.0`.


## Dependency Updates


### Swagger Annotations 3.0

The dependency `io.swagger.core.v3:swagger-annotations-jakarta` has been replaced with `io.swagger.core.v3:swagger-annotations` 3.0.0, which is the Jakarta variant since swagger-core 3.0.0. This affects applications using the `powerauth-client-model` or `powerauth-fido2-model` libraries. If your application declares or manages `swagger-annotations-jakarta`, switch it to `swagger-annotations` 3.0.0, otherwise both artifacts with the same classes end up on the classpath.


### Spring Boot 4.2

PowerAuth Server and PowerAuth Admin have been upgraded to Spring Boot 4.2. Check the changes below against your configuration. See also the [Spring Boot 4.2 Release Notes](https://github.com/spring-projects/spring-boot/wiki/Spring-Boot-4.2-Release-Notes).

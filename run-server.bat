@echo off
cd /d "%~dp0"
call mvn -q dependency:copy-dependencies -DincludeScope=compile
java -cp "target\classes;target\dependency\*" ru.course.server.VaultServer 8080 vault-data

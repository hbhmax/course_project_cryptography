@echo off
cd /d "%~dp0"
call mvn -q dependency:copy-dependencies -DincludeScope=compile
java -cp "target\classes;target\dependency\*" ru.course.client.VaultClient

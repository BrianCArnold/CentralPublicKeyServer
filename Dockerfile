# Build the single page app first so its output can be copied into the API's wwwroot.
FROM node:22-alpine AS web
WORKDIR /src/web
COPY src/web/package.json src/web/package-lock.json ./
RUN npm ci
COPY src/web/ ./
RUN npm run build -- --outDir /web-dist --emptyOutDir

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS api
WORKDIR /src
COPY CentralPublicKeyServer.slnx ./
COPY src/CentralPublicKeyServer.Api/CentralPublicKeyServer.Api.csproj src/CentralPublicKeyServer.Api/
COPY tests/CentralPublicKeyServer.Tests/CentralPublicKeyServer.Tests.csproj tests/CentralPublicKeyServer.Tests/
RUN dotnet restore src/CentralPublicKeyServer.Api/CentralPublicKeyServer.Api.csproj
COPY src/CentralPublicKeyServer.Api/ src/CentralPublicKeyServer.Api/
COPY --from=web /web-dist/ src/CentralPublicKeyServer.Api/wwwroot/
RUN dotnet publish src/CentralPublicKeyServer.Api/CentralPublicKeyServer.Api.csproj \
    -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app
COPY --from=api /app ./

# Where the SSH host key is kept. Created here, owned by the account the application runs as,
# so that a named volume mounted over it inherits that ownership: Docker seeds an empty volume
# from the image, and a directory made by the mount instead would belong to root and be
# unwritable by a process that is deliberately not root.
RUN mkdir -p /var/lib/cpks && chown $APP_UID /var/lib/cpks

# The published keys are public, but the process that serves them has no reason to run as root.
USER $APP_UID
EXPOSE 8080
EXPOSE 2222
ENTRYPOINT ["dotnet", "CentralPublicKeyServer.Api.dll"]
